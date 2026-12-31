# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""File work as a regular user: the kernel checks their permissions.

The server runs as root with many threads, so it can't setuid. Linux keeps
the filesystem uid, gid and supplementary groups per thread, though, and a
thread whose filesystem uid isn't 0 loses root's file capabilities
(overriding permissions, chown...). as_user() switches the calling thread to
the user for the length of a with block and back after, so open, list,
rename and delete there succeed or fail exactly as they would for that user.

glibc's setgroups() changes every thread of the process, so the groups are
set with the raw system call, whose number differs per architecture.

Programs started inside such a block run as root again (exec resets the
filesystem uid), so commands go through user_cmd(), which runs them as the
user with setpriv.
"""

import ctypes
import logging
import os
import platform
import pwd
import threading
from contextlib import contextmanager
from typing import NamedTuple, Optional

logger = logging.getLogger(__name__)

# setgroups (setgroups32 on 32-bit x86 and arm, s390x's only one) by `uname -m`
_SETGROUPS = {
    "x86_64": 116, "aarch64": 159, "arm64": 159, "riscv64": 159, "loongarch64": 159,
    "ppc64le": 81, "ppc64": 81, "s390x": 206,
    "armv7l": 206, "armv6l": 206, "armv8l": 206, "i386": 206, "i686": 206,
}

_libc = ctypes.CDLL(None, use_errno=True)
_local = threading.local()


class Creds(NamedTuple):
    name: str
    uid: int
    gid: int
    gids: tuple


def creds_for(username: str) -> Creds:
    pw = pwd.getpwnam(username)
    return Creds(pw.pw_name, pw.pw_uid, pw.pw_gid, tuple(sorted(set(os.getgrouplist(pw.pw_name, pw.pw_gid)))))


def _setgroups_nr(machine, bits):
    # uname names the kernel, but the syscall numbers are the process's own:
    # a 32-bit system started with a 64-bit kernel (Raspberry Pi OS 32-bit
    # on a Pi 4, i386 on amd64) makes 32-bit calls
    if bits == 32 and machine in ("aarch64", "arm64", "x86_64"):
        return 206
    return _SETGROUPS.get(machine)


def _setgroups(gids):
    nr = _setgroups_nr(platform.machine(), ctypes.sizeof(ctypes.c_void_p) * 8)
    if nr is None:
        raise OSError(f"don't know how to change groups per thread on {platform.machine()}")
    arr = (ctypes.c_uint32 * max(1, len(gids)))(*gids)
    if _libc.syscall(ctypes.c_long(nr), ctypes.c_size_t(len(gids)), arr) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"setgroups: {os.strerror(e)}")


def _switch(uid, gid, gids):
    _setgroups(gids)
    _libc.setfsgid(gid)
    _libc.setfsuid(uid)
    # Both return the previous id and can't report failure; asking with -1
    # (never valid) returns the current one
    if _libc.setfsuid(-1) != uid or _libc.setfsgid(-1) != gid:
        raise OSError(f"couldn't switch this thread to uid {uid}, gid {gid}")


_ROOT_GROUPS = tuple(os.getgroups())


@contextmanager
def as_user(creds: Optional[Creds]):
    """Run the block with creds' file permissions; None (an administrator)
    or already inside another as_user changes nothing."""
    if creds is None or getattr(_local, "creds", None) is not None:
        yield
        return
    if os.geteuid() != 0:
        raise PermissionError("switching users needs root")
    try:
        _switch(creds.uid, creds.gid, creds.gids)
    except BaseException:
        _restore()
        raise
    _local.creds = creds
    try:
        yield
    finally:
        _local.creds = None
        _restore()


def _restore():
    try:
        _libc.setfsuid(0)
        _libc.setfsgid(0)
        _setgroups(_ROOT_GROUPS)
    except BaseException:
        # A thread left as someone else would do root's work with their
        # permissions (or worse, the other way round later): stop the server
        logger.critical("Couldn't switch a thread back to root; stopping", exc_info=True)
        os._exit(70)


def user_cmd(creds: Optional[Creds], cmd: list) -> list:
    """cmd, run as creds' user (with their groups) when creds is set."""
    if creds is None:
        return cmd
    groups = ["--groups=" + ",".join(str(g) for g in creds.gids)] if creds.gids else ["--clear-groups"]
    return ["setpriv", f"--reuid={creds.uid}", f"--regid={creds.gid}", *groups,
            "--inh-caps=-all", "--no-new-privs", "--", *cmd]
