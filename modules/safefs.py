#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""File work that never follows a symlink on the way, for root working in
folders other people can write to.

A path checked first and used later by name is looked up again by the
kernel, and anyone who can rename a folder along it can swap that folder for
a link in between: root's write would then land where the link points
(/etc/cron.d, say). Here a path is opened one name at a time, refusing links,
and the work is done relative to the folder that was opened, so it happens
there or not at all. A swap shows as Replaced.

Paths given are absolute and already resolved (filebrowser._safe_path):
links the owner set up on purpose, like /srv/data -> /mnt/disk, were
followed then.
"""

import errno
import os
import shutil
import stat
from contextlib import contextmanager

PATH = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
# Copy and move create files with this mode, then give them the source's
NEW = 0o600


class Replaced(OSError):
    def __init__(self, path):
        super().__init__(errno.ENOTDIR, f"{path} changed while it was being worked on: a folder in it "
                                        "isn't a folder any more (it may have been replaced by a link)")

    def __str__(self):
        return self.strerror


def _walk(path) -> int:
    path = os.fspath(path)
    names = [n for n in path.split("/") if n]
    if not path.startswith("/") or any(n in (".", "..") for n in names):
        raise ValueError(f"not a resolved path: {path}")
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in names:
            nfd = os.open(name, PATH | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = nfd
    except NotADirectoryError:
        os.close(fd)
        raise Replaced(path) from None
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def folder(path):
    """The folder at path, held open (O_PATH): use it as dir_fd."""
    fd = _walk(path)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def item(path):
    """(its folder held open, its name) for work on the item itself."""
    parent, name = os.path.split(os.fspath(path))
    if not name:
        raise ValueError("the top folder")
    with folder(parent) as fd:
        yield fd, name


def lstat(dfd, name):
    return os.stat(name, dir_fd=dfd, follow_symlinks=False)


def exists(dfd, name) -> bool:
    try:
        lstat(dfd, name)
        return True
    except FileNotFoundError:
        return False


def chown(dfd, name, uid, gid):
    os.chown(name, uid, gid, dir_fd=dfd, follow_symlinks=False)


def chmod(dfd, name, mode) -> bool:
    """Linux can't chmod a name without following a link at it, so the item
    is opened (O_PATH, nothing read) and changed through that; a link is
    left alone. False for a link."""
    fd = os.open(name, PATH, dir_fd=dfd)
    try:
        if stat.S_ISLNK(os.fstat(fd).st_mode):
            return False
        os.chmod(f"/proc/self/fd/{fd}", mode)
        return True
    finally:
        os.close(fd)


def remove(dfd, name, keep=()):
    """A folder with all in it (rmtree doesn't follow links), or a file or link.
    keep: paths in it (name/a/link) left there, with the folders they're in."""
    if name in keep:
        return
    inside = [k[len(name) + 1:] for k in keep if k.startswith(name + "/")]
    if inside:
        fd = os.open(name, DIR, dir_fd=dfd)
        try:
            for n in os.listdir(fd):
                remove(fd, n, inside)
        finally:
            os.close(fd)
        return
    if stat.S_ISDIR(lstat(dfd, name).st_mode):
        shutil.rmtree(name, dir_fd=dfd)
    else:
        os.unlink(name, dir_fd=dfd)


def open_read(dfd, name, st=None):
    """A regular file for reading, or None when it isn't one (or isn't the
    one st describes any more). Never a link, and never waits on a pipe."""
    fd = os.open(name, READ, dir_fd=dfd)
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode) or (st is not None and not os.path.samestat(st, fst)):
        os.close(fd)
        return None
    return fd


def copy_meta(sfd, dfd, st, times=True, mode=None):
    """What shutil.copystat copies (extended attributes, ACLs among them,
    the mode, the times), and the owner where allowed, from one open item
    to another. mode: another mode to give it than the source's."""
    try:
        for attr in os.listxattr(sfd):
            try:
                os.setxattr(dfd, attr, os.getxattr(sfd, attr))
            except OSError:
                pass
    except OSError:
        pass
    try:
        os.fchown(dfd, st.st_uid, st.st_gid)
    except OSError:
        pass  # a regular user can't give things away
    try:
        os.fchmod(dfd, stat.S_IMODE(st.st_mode) if mode is None else mode)  # after chown, which clears set-ID bits
    except OSError as e:
        # FAT and exFAT drives have no modes of their own (the mount options
        # give every file one) and refuse any other, so the copy keeps theirs
        if e.errno not in (errno.EPERM, errno.EOPNOTSUPP):
            raise
    if times:
        os.utime(dfd, ns=(st.st_atime_ns, st.st_mtime_ns))


def _data(sfd, dfd):
    try:
        # A reflink or a copy in the kernel where the filesystem can
        while os.copy_file_range(sfd, dfd, 1 << 30):
            pass
        return
    except OSError as e:
        if e.errno not in (errno.EXDEV, errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.EBADF):
            raise
    # Both offsets are where copy_file_range left them
    while chunk := os.read(sfd, 1 << 20):
        view = memoryview(chunk)
        while view:
            view = view[os.write(dfd, view):]


def copy(sdir, sname, ddir, dname, exact=False, skipped=None) -> int:
    """Copy an item (a folder with all in it) to dname in ddir, which must not
    exist: links as links, never followed; devices, pipes and sockets left
    out. Owners are kept where allowed; set-user/group-ID bits on files only
    when exact (a move). Returns the number of items copied.

    skipped: a list to put the links a filesystem can't hold (FAT, exFAT) in,
    as paths from the source's folder (sname/a/link), instead of stopping."""
    made = set()  # folders this copy created, so copying a folder into itself stops there
    count = 0

    def one(sd, sn, dd, dn, rel):
        """Copy one item; a folder's (source fd, new fd, stat) to fill in."""
        nonlocal count
        st = lstat(sd, sn)
        if stat.S_ISLNK(st.st_mode):
            try:
                os.symlink(os.readlink(sn, dir_fd=sd), dn, dir_fd=dd)
            except OSError as e:
                if skipped is None or e.errno not in (errno.EPERM, errno.EOPNOTSUPP):
                    raise
                skipped.append(rel)
                return None
            try:
                chown(dd, dn, st.st_uid, st.st_gid)
            except OSError:
                pass
            count += 1
            return None
        if stat.S_ISDIR(st.st_mode):
            if (st.st_dev, st.st_ino) in made:
                return None
            sfd = os.open(sn, DIR, dir_fd=sd)
            try:
                if not os.path.samestat(st, os.fstat(sfd)):
                    raise Replaced(sn)
                os.mkdir(dn, 0o700, dir_fd=dd)
                dfd = os.open(dn, DIR, dir_fd=dd)
            except BaseException:
                os.close(sfd)
                raise
            dst = os.fstat(dfd)
            made.add((dst.st_dev, dst.st_ino))
            count += 1
            return sfd, dfd, st
        if stat.S_ISREG(st.st_mode):
            sfd = open_read(sd, sn, st)
            if sfd is None:
                return None
            try:
                dfd = os.open(dn, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, NEW, dir_fd=dd)
                try:
                    _data(sfd, dfd)
                    mode = stat.S_IMODE(st.st_mode)
                    copy_meta(sfd, dfd, st, mode=mode if exact else mode & ~(stat.S_ISUID | stat.S_ISGID))
                finally:
                    os.close(dfd)
            finally:
                os.close(sfd)
            count += 1
        return None

    top = one(sdir, sname, ddir, dname, sname)
    if not top:
        return count
    # A stack, not recursion: a deep tree mustn't hit Python's limit
    stack = [(*top, iter(sorted(os.listdir(top[0]))), sname)]
    try:
        while stack:
            sfd, dfd, st, names, rel = stack[-1]
            name = next(names, None)
            if name is None:
                stack.pop()
                try:
                    copy_meta(sfd, dfd, st)  # times last, after what went in
                finally:
                    os.close(sfd)
                    os.close(dfd)
                continue
            try:
                sub = one(sfd, name, dfd, name, f"{rel}/{name}")
            except FileNotFoundError:
                continue  # gone since the folder was listed
            if sub:
                stack.append((*sub, iter(sorted(os.listdir(sub[0]))), f"{rel}/{name}"))
    finally:
        for sfd, dfd, *_ in stack:
            os.close(sfd)
            os.close(dfd)
    return count
