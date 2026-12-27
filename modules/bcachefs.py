#!/usr/bin/env python3
"""bcachefs: multi-device filesystems with replication, compression,
encryption, tiering (fast devices in front of slow ones), subvolumes and
snapshots.

Filesystems are found through /proc/mounts and /sys/fs/bcachefs (mounted)
and lsblk (not mounted). ThothNAS mounts them at /srv/dev-disk-by-uuid-<uuid>
and manages only its own marked lines in /etc/fstab. Snapshot and scrub jobs
run through the job runner.
"""

import glob
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import uuid as uuidlib
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required, operate
from db import get_db, get_settings, set_setting, insert_row, update_row
from features import Feature, guard_blueprint, not_on_arm32, register, update_in_task
from i18n import N_, gettext as _, ngettext
from scheduler import sync_cron, valid_cron
from tasks import attach, detach, run_command, start_task, task_response
from modules import notify, snapshots, svc

bcachefs_bp = Blueprint("bcachefs", __name__)

SYSFS = "/sys/fs/bcachefs"
SYS_BLOCK = "/sys/class/block"
KEYS_DIR = "/etc/bcachefs/keys"
SOURCES = "/etc/apt/sources.list.d/thothnas-bcachefs.sources"
FSTAB = "/etc/fstab"
FSTAB_MARK = "# thothnas-bcachefs"
LOG_FILE = "/var/log/thothnas-bcachefs.log"
SUITES = ("bcachefs-tools-release", "bcachefs-tools-snapshot")
# How a module is built when there's no prebuilt one; auto is DKMS unless
# the toolchain it would get is too old (see bcachefs_prepare.yml)
MODULE_BUILDS = ("auto", "dkms", "container")
MODULE_DEFAULTS = "/etc/default/thothnas-bcachefs"
BUILD_LOGS = "/var/lib/thothnas/bcachefs/build"
# The oldest rustc the module builds with (bcachefs-tools 1.40 and newer;
# fs/Makefile.rust's RUSTC_MIN)
RUSTC_MIN = (1, 89, 0)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
COMPRESSION = ("none", "lz4", "gzip", "zstd")
CHECKSUMS = ("crc32c", "crc64", "xxhash", "none")
DEVICE_STATES = ("rw", "ro", "evacuating", "spare")
# On-disk superblock (struct bch_sb, bcachefs_format.h)
SB_OFFSET = 4096
SB_MAGIC = bytes.fromhex("c68573f666ce90a9d96a60cf803df7ef")
SB_FIXED_SIZE = 752
SB_FIELD_CRYPT = 2


def _suite() -> str:
    s = get_settings("bcachefs_").get("suite")
    return s if s in SUITES else SUITES[0]


def _module_build() -> str:
    b = get_settings("bcachefs_").get("modulebuild")
    return b if b in MODULE_BUILDS else MODULE_BUILDS[0]


def _build_in_use() -> str:
    """dkms or container: what the last install chose (auto resolved)."""
    m = re.search(r"(?m)^BCACHEFS_MODULE_BUILD=(\w+)", _read(MODULE_DEFAULTS))
    return m.group(1) if m else "dkms"


def _mounted_names() -> list:
    return [f["mountpoint"] for f in filesystems()]


def _in_use() -> str:
    m = _mounted_names()
    return _("bcachefs filesystems are mounted (%(paths)s); unmount them first", paths=', '.join(m)) if m else ""


# No bcachefs command may wait for a passphrase: ThothNAS runs them
# unattended. Since 1.40, stdin on /dev/null means "started by init" and the
# question goes to systemd-ask-password with no timeout (mount or fsck of an
# encrypted filesystem whose key isn't loaded, show-super without the key);
# an empty pipe reads as a script with no answer, and it gives up. So every
# command here gets one (_run, run_command's no_input, _stream).

# bcachefs, modinfo and wipefs live in /usr/sbin
ENV = {**os.environ, "PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin"}


def _kernel_without_module() -> str:
    """The newest installed kernel when it has no bcachefs module."""
    kernels = [os.path.basename(p)[len("vmlinuz-"):] for p in glob.glob("/boot/vmlinuz-*")]
    kernels = [k for k in kernels if os.path.isdir(f"/lib/modules/{k}")]
    if not kernels:
        return ""
    newest = sorted(kernels, key=lambda k: [int(x) if x.isdigit() else x for x in re.split(r"[.-]", k)])[-1]
    try:
        r = subprocess.run(["modinfo", "-k", newest, "bcachefs"], capture_output=True, env=ENV)
    except OSError:
        return ""
    return newest if r.returncode else ""


_ARM32 = not_on_arm32("there are no bcachefs modules for them")


def _unavailable() -> str:
    """bcachefs-tools and its kernel modules are only built for Debian, and
    the modules for 64-bit systems only."""
    if why := _ARM32():
        return why
    try:
        with open("/etc/os-release") as f:
            distro = dict(l.rstrip("\n").split("=", 1) for l in f if "=" in l).get("ID", "").strip('"')
    except OSError:
        return ""
    return "" if distro == "debian" else "its packages are published for Debian only"


def _marker(kver) -> str:
    return _read(f"/lib/modules/{kver}/updates/.bcachefs-prebuilt-version").strip()


def _update_reason() -> str:
    k = _kernel_without_module()
    if k:
        return _("kernel %(kernel)s has no bcachefs module yet; updating builds one", kernel=k)
    chosen, dkms = _module_build(), dpkg_state(_run("dpkg-query", "-W", "-f=${Status}", "bcachefs-kernel-dkms")[1])
    if chosen == "container" and dkms != "absent":
        return _("the module is to be built in a container, but DKMS still builds it; updating switches over")
    if chosen == "dkms" and _marker(os.uname().release).startswith("container:"):
        return _("the module is to be built with DKMS, but it was built in a container; updating switches over")
    return ""


FEATURE = register(Feature(
    id="bcachefs", name="bcachefs", section=N_("Storage"), icon="fa fa-cubes-stacked",
    host_only=N_("its kernel module and the disks themselves"),
    description=N_("Multi-device filesystems with replication, compression, encryption, caching tiers and snapshots."),
    packages=["bcachefs-tools"],
    install_recommends=False,
    pre_install="filesystems/bcachefs_prepare.yml",
    post_install="filesystems/bcachefs_loaded.yml",
    post_uninstall="filesystems/bcachefs_cleanup.yml",
    hook_vars=lambda: {"bcachefs_suite": _suite(), "bcachefs_modulebuild": _module_build()},
    install_note=N_("bcachefs-tools comes from apt.bcachefs.org, which is added to your apt sources if it isn't there. "
                    "bcachefs is no longer part of the Linux kernel: a prebuilt module for your kernel is downloaded "
                    "from module.bcachefs.org when one exists, otherwise it is built here (Proxmox kernels always), "
                    "which can take several minutes. Since bcachefs 1.40 that build needs a newer Rust than Debian 13 "
                    "has, so it runs in a container (with Docker if it's installed, otherwise Podman is added) "
                    "unless DKMS can build it."),
    in_use=_in_use,
    update_reason=_update_reason,
    unavailable=_unavailable,
))
guard_blueprint(bcachefs_bp, "bcachefs")


# --- Discovery ---

def _run(*cmd, timeout=60):
    # An empty pipe for stdin, never /dev/null (see ENV)
    return svc.capture(cmd, timeout=timeout, env=ENV, input="")


def _unescape(path):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def read_superblock(device):
    """uuid, label and encryption from the raw superblock: works for an
    encrypted filesystem whose key this process can't see."""
    try:
        with open(device, "rb") as f:
            f.seek(SB_OFFSET)
            raw = f.read(SB_FIXED_SIZE)
            if len(raw) == SB_FIXED_SIZE:
                rest = min(int.from_bytes(raw[124:128], "little") * 8, 1 << 20)
                raw += f.read(rest)
    except OSError:
        return None
    return parse_superblock(raw)


def parse_superblock(raw):
    if len(raw) < SB_FIXED_SIZE or raw[24:40] != SB_MAGIC:
        return None
    end = SB_FIXED_SIZE + int.from_bytes(raw[124:128], "little") * 8
    if len(raw) < end:
        return None
    fields, off = [], SB_FIXED_SIZE
    while off + 8 <= end:
        u64s, ftype = int.from_bytes(raw[off:off + 4], "little"), int.from_bytes(raw[off + 4:off + 8], "little")
        if not u64s:
            break
        fields.append(ftype)
        off += u64s * 8
    return {"uuid": str(uuidlib.UUID(bytes=raw[56:72])), "label": raw[72:104].rstrip(b"\0").decode("utf-8", "replace"),
            "encrypted": SB_FIELD_CRYPT in fields}


def _choice(value):
    """sysfs shows choices as "a [b] c"; the bracketed one is set."""
    m = re.search(r"\[([^\]]*)\]", value)
    return m.group(1) if m else value.strip()


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _human_size(s) -> int:
    m = re.match(r"^\s*([0-9.]+)\s*([kKmMgGtTpP]?)i?[bB]?\s*$", s or "")
    if not m:
        return 0
    return int(round(float(m.group(1)) * (1024 ** ("kmgtp".index(m.group(2).lower()) + 1) if m.group(2) else 1)))


def _sysfs_dir(uuid, devices):
    if uuid and os.path.isdir(f"{SYSFS}/{uuid}"):
        return f"{SYSFS}/{uuid}"
    knames = {os.path.basename(os.path.realpath(d)) for d in devices if d}
    for d in glob.glob(f"{SYSFS}/*"):
        for dev in glob.glob(f"{d}/dev-*"):
            try:
                if os.path.basename(os.readlink(f"{dev}/block")) in knames:
                    return d
            except OSError:
                continue
    return None


def _members(sysfs):
    """{slot: device path} of online members."""
    out = {}
    for dev in glob.glob(f"{sysfs}/dev-*"):
        m = re.search(r"/dev-(\d+)$", dev)
        try:
            kname = os.path.basename(os.readlink(f"{dev}/block"))
        except OSError:
            continue
        dm = _read(f"/sys/block/{kname}/dm/name")
        out[int(m.group(1))] = f"/dev/mapper/{dm}" if dm else f"/dev/{kname}"
    return dict(sorted(out.items()))


def filesystems() -> list:
    """Mounted bcachefs filesystems."""
    result, seen = [], set()
    try:
        with open("/proc/mounts") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or parts[2] != "bcachefs":
            continue
        source, mnt = parts[0], _unescape(parts[1])
        sources = source.split(":")
        sysfs = _sysfs_dir(None, sources)
        members = _members(sysfs) if sysfs else {}
        devices = list(members.values()) or sources
        sb = None
        for d in devices:
            sb = read_superblock(d)
            if sb:
                break
        uuid = sb["uuid"] if sb else ""
        if not uuid:
            m = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", mnt)
            name = os.path.basename(sysfs or "")
            uuid = m.group(1) if m else name if UUID_RE.match(name) else ""
        key = uuid or sysfs or mnt
        if key in seen:
            continue
        seen.add(key)
        try:
            st = os.statvfs(mnt)
            total, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
        except OSError:
            total = free = 0
        replicas = _read(f"{sysfs}/options/data_replicas") if sysfs else ""
        result.append({
            "uuid": uuid, "label": (sb or {}).get("label", ""), "mountpoint": mnt, "sysfs": sysfs,
            "devices": devices, "members": members, "encrypted": bool(sb and sb["encrypted"]),
            "replicas": int(replicas) if replicas.isdigit() else 1, "total": total, "used": max(total - free, 0),
            "autounlock": bool(uuid) and os.path.exists(f"{KEYS_DIR}/{uuid}.key"),
            "boot": bool(uuid) and _fstab_line(uuid) is not None,
        })
    return result


def _lsblk():
    rc, out, _x = _run("lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,TYPE,FSTYPE,PTTYPE,UUID,LABEL,MOUNTPOINTS,RO,TRAN,MODEL,SERIAL")
    try:
        return json.loads(out).get("blockdevices", []) if rc == 0 else []
    except ValueError:
        return []


def _flatten(nodes, parent=None):
    for n in nodes:
        n["_parent"] = parent
        yield n
        yield from _flatten(n.get("children") or [], n)


def unmounted() -> list:
    """bcachefs filesystems found on devices but not mounted."""
    mounted = {f["uuid"] for f in filesystems()}
    groups = {}
    for n in _flatten(_lsblk()):
        if n.get("fstype") == "bcachefs" and n.get("uuid") and n["uuid"] not in mounted:
            groups.setdefault(n["uuid"], {"uuid": n["uuid"], "label": n.get("label") or "", "devices": []})
            groups[n["uuid"]]["devices"].append(n["path"])
    for g in groups.values():
        sb = next((s for s in (read_superblock(d) for d in g["devices"]) if s), None)
        g["encrypted"] = bool(sb and sb["encrypted"])
        g["autounlock"] = os.path.exists(f"{KEYS_DIR}/{g['uuid']}.key")
        g["boot"] = _fstab_line(g["uuid"]) is not None
    return list(groups.values())


def _by_id(path):
    """A stable /dev/disk/by-id name for a device, if there is one."""
    real = os.path.realpath(path)
    best = None
    for link in sorted(glob.glob("/dev/disk/by-id/*")):
        if os.path.realpath(link) == real:
            name = os.path.basename(link)
            if name.startswith(("ata-", "nvme-", "scsi-", "usb-", "virtio-")) and "eui." not in name:
                return link
            best = best or link
    return best or path


def candidates() -> list:
    """Whole disks with nothing on them: no partition table, filesystem or
    other signature, nothing built on top (LVM, device-mapper, md), not
    mounted, writable, not USB. Never partitions, zvols or virtual devices."""
    from modules import blockdev
    out, shared = [], blockdev.exported()
    for n in _lsblk():
        name = n["name"]
        if n.get("type") != "disk" or n.get("ro") or n.get("fstype") or n.get("pttype") or n.get("children"):
            continue
        if os.path.basename(os.path.realpath(n["path"])) in shared:
            continue
        if name.startswith(("zram", "loop", "sr", "fd", "zd", "nbd", "rbd", "ram", "md", "dm-")) or n.get("tran") == "usb":
            continue
        if any(m for m in (n.get("mountpoints") or []) if m):
            continue
        holders = f"/sys/block/{name}/holders"
        if os.path.isdir(holders) and os.listdir(holders):
            continue
        desc = " ".join(x for x in (n.get("model") or "", n.get("serial") and f"S/N {n['serial']}" or "") if x)
        out.append({"device": _by_id(n["path"]), "path": n["path"], "size": n.get("size") or 0,
                    "description": desc.strip() or n["path"]})
    return out


def get_fs(uuid):
    for f in filesystems():
        if f["uuid"] == uuid:
            return f
    raise LookupError(f"bcachefs filesystem {uuid} is not mounted")


def _mount_for(path):
    """The bcachefs mount point that holds path (the longest match)."""
    best = None
    for f in filesystems():
        m = f["mountpoint"]
        if (path == m or path.startswith(m.rstrip("/") + "/")) and (not best or len(m) > len(best["mountpoint"])):
            best = f
    return best


# --- fstab: only ThothNAS's own marked lines ---

def _fstab_line(uuid):
    try:
        with open(FSTAB) as f:
            for line in f:
                if not line.lstrip().startswith("#") and (f"UUID={uuid}" in line or f"/by-uuid/{uuid}" in line):
                    return line.rstrip("\n")
    except OSError:
        pass
    return None


def fstab_add(uuid, mnt):
    if _fstab_line(uuid):
        return
    # A last line without its newline would run into ours
    glued = False
    try:
        with open(FSTAB, "rb") as f:
            if f.seek(0, os.SEEK_END):
                f.seek(-1, os.SEEK_END)
                glued = f.read(1) != b"\n"
    except OSError:
        pass
    with open(FSTAB, "a") as f:
        f.write(("\n" if glued else "") + f"UUID={uuid}  {mnt}  bcachefs  defaults,nofail,x-systemd.device-timeout=90  0  0  {FSTAB_MARK}\n")
    _run("systemctl", "daemon-reload")


def fstab_remove(uuid) -> bool:
    """Remove ThothNAS's line for uuid; False when the line isn't ThothNAS's."""
    with open(FSTAB) as f:
        lines = f.readlines()
    keep = [l for l in lines if not (FSTAB_MARK in l and f"UUID={uuid}" in l)]
    if len(keep) == len(lines):
        return False
    with open(FSTAB + ".tmp", "w") as f:
        f.writelines(keep)
    os.replace(FSTAB + ".tmp", FSTAB)
    _run("systemctl", "daemon-reload")
    return True


def _mountpoint(uuid):
    return f"/srv/dev-disk-by-uuid-{uuid}"


def _save_key(uuid, passphrase):
    os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
    path = f"{KEYS_DIR}/{uuid}.key"
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(passphrase)


# thothnas.service has a session keyring of its own (systemd's KeyringMode=
# private), not linked to root's user keyring, where unlock puts the key by
# default: mount would not find it (ENOKEY)
UNLOCK = ["bcachefs", "unlock", "-k", "session"]


def _unlock(task, device, passphrase) -> int:
    fd, tmp = tempfile.mkstemp(prefix="bcachefs-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(passphrase)
        return run_command(task, UNLOCK + ["-f", tmp, device], env=ENV, no_input=True)
    finally:
        os.unlink(tmp)


def _mount(task, uuid, devices, boot) -> int:
    mnt = _mountpoint(uuid)
    os.makedirs(mnt, exist_ok=True)
    rc = run_command(task, ["mount", "-t", "bcachefs", ":".join(devices), mnt], env=ENV, no_input=True)
    if rc == 0 and boot:
        fstab_add(uuid, mnt)
        task.write(f"Mounted at {mnt}, also at boot.\n")
    elif rc == 0:
        svc.note_mount("bcachefs", "/bcachefs/", mnt)
    return rc


# --- Page and state ---

@bcachefs_bp.route("/")
@login_required
def index():
    return render_template("bcachefs/index.html", compression=COMPRESSION, checksums=CHECKSUMS, states=DEVICE_STATES)


def dpkg_state(status) -> str:
    """installed, failed (unpacked or half-configured: what a DKMS build
    failing in postinst leaves) or absent, from dpkg-query's ${Status}."""
    word = (status.split() or [""])[-1]
    if word in ("installed", "triggers-awaited", "triggers-pending"):
        return "installed"
    return "failed" if word in ("unpacked", "half-configured", "half-installed") else "absent"


def build_error_line(lines) -> str:
    """Why a module build failed, from its log: bcachefs's own "bcachefs
    requires Rust ..." (it lists all that's missing), else the first
    compiler or make error, else ""."""
    first = ""
    for line in lines:
        line = line.strip()
        m = re.search(r"(bcachefs requires Rust\..*?)(\s*\.\s*Stop\.)?$", line)
        if m:
            return m.group(1)
        if not first and re.search(r"(\berror(\[E\d+\])?:|\*\*\*.*Stop\.)", line, re.I):
            first = line
    return first


def rustc_too_old(version_output):
    """The rustc version from `rustc --version` when older than RUSTC_MIN,
    "" when there is none, None when it is new enough."""
    m = re.match(r"rustc (\d+)\.(\d+)\.(\d+)", version_output.strip())
    if not m:
        return ""
    v = tuple(int(x) for x in m.groups())
    return ".".join(m.groups()) if v < RUSTC_MIN else None


def _log_lines(path) -> list:
    try:
        with open(path, errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def _container_build_error(kver) -> str:
    log = f"{BUILD_LOGS}/{kver}.log"
    lines = _log_lines(log)
    why = build_error_line(lines)
    if not why:
        # No compiler error: the image or source step failed, and its last
        # line says why (not the exit code line the helper adds)
        why = next((l.strip() for l in reversed(lines) if l.strip() and not l.startswith("# exit code:")), "")
    if why:
        return _("%(reason)s (build log: %(log)s)", reason=why, log=log)
    if not os.path.isfile(f"/lib/modules/{kver}/build/Makefile"):
        return _("Missing: kernel headers for %(kernel)s.", kernel=kver)
    if not any(shutil.which(e, path=ENV["PATH"]) for e in ("docker", "podman")):
        return _("No container engine is installed. Update bcachefs on the Features page to add Podman.")
    return _("No module has been built yet. Update bcachefs on the Features page to build it.")


def _dkms_build_error(kver) -> str:
    logs = glob.glob(f"/var/lib/dkms/bcachefs/*/{kver}/*/log/make.log") + glob.glob("/var/lib/dkms/bcachefs/*/build/make.log")
    for log in sorted(logs, key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0, reverse=True):
        lines = _log_lines(log)
        why = build_error_line(lines)
        if not why:
            continue
        # DKMS reuses build/ for every kernel, and its first line names
        # which; a failure for another kernel need not apply to this one
        m = re.search(r" for kernel (\S+)", lines[0] if lines else "")
        if m and m.group(1) != kver:
            continue
        return _("%(reason)s (build log: %(log)s)", reason=why, log=log)
    missing = []
    if not os.path.isdir(f"/lib/modules/{kver}/build"):
        missing.append(_("kernel headers for %(kernel)s", kernel=kver))
    old = rustc_too_old(_run("rustc", "--version")[1])
    want = ".".join(map(str, RUSTC_MIN))
    if old == "":
        missing.append(_("rustc %(version)s or newer", version=want))
    elif old:
        missing.append(_("rustc %(version)s or newer (installed: %(installed)s)", version=want, installed=old))
    else:
        sysroot = _run("rustc", "--print", "sysroot")[1].strip()
        if not os.path.isdir(f"{sysroot}/lib/rustlib/src/rust/library"):
            missing.append(_("rust-src for the installed rustc"))
    if not shutil.which("bindgen", path=ENV["PATH"]):
        missing.append("bindgen")
    return _("Missing: %(what)s.", what=", ".join(missing)) if missing else ""


def _module_state():
    kver = os.uname().release
    loaded = os.path.isdir("/sys/module/bcachefs")
    marker = _marker(kver)
    dkms = dpkg_state(_run("dpkg-query", "-W", "-f=${Status}", "bcachefs-kernel-dkms")[1])
    in_use = _build_in_use()
    provider = ("container" if marker.startswith("container:") else "prebuilt" if marker
                else "container" if in_use == "container" else "dkms" if dkms != "absent" else "none")
    rc_mi, mi, _x = _run("modinfo", "-k", kver, "-F", "version", "bcachefs")
    rc_v, ver, _x = _run("bcachefs", "version")
    built = loaded or rc_mi == 0
    error = ""
    if not built:
        error = (_container_build_error(kver) if provider == "container"
                 else _dkms_build_error(kver) if provider == "dkms" else "")
    return {"kernel": kver, "loaded": loaded, "built": built, "module_version": mi.strip(),
            "provider": provider, "tools": ver.strip() if rc_v == 0 else "",
            "newer_kernel_missing": _kernel_without_module(),
            # The running kernel's package was removed (by autoremove, say):
            # nothing can be built or loaded for it until a reboot
            "kernel_removed": not os.path.isdir(f"/lib/modules/{kver}/kernel"),
            "dkms": dkms, "build_error": error, "build": _module_build(), "build_in_use": in_use}


def _repo_state():
    """The suite used, and whether ThothNAS manages the apt source."""
    found = None
    for p in ["/etc/apt/sources.list"] + sorted(glob.glob("/etc/apt/sources.list.d/*")):
        text = _read(p)
        if "apt.bcachefs.org" in text:
            m = re.search(r"bcachefs-tools-(release|snapshot)", text)
            found = {"file": p, "suite": f"bcachefs-tools-{m.group(1)}" if m else "", "managed": p == SOURCES}
            if p == SOURCES:
                break
    return found


@bcachefs_bp.route("/api/state")
@login_required
def state():
    fss = filesystems()
    for f in fss:
        f.pop("members", None)
    return jsonify({"module": _module_state(), "repo": _repo_state(), "suite": _suite(), "filesystems": fss,
                    "unmounted": unmounted()})


@bcachefs_bp.route("/api/suite", methods=["PUT"])
@login_required
def put_suite():
    suite = str((request.get_json(silent=True) or {}).get("suite", ""))
    if suite not in SUITES:
        return jsonify({"error": _("unknown suite")}), 400
    set_setting("bcachefs_suite", suite)
    if not os.path.exists(SOURCES):
        return jsonify({"ok": True, "note": "saved; the apt source isn't managed by ThothNAS, so it was not changed"})

    def work(task):
        with open(SOURCES) as f:
            text = f.read()
        with open(SOURCES, "w") as f:
            f.write(re.sub(r"(?m)^Suites:.*$", f"Suites: {suite}", text))
        task.write(f"Switched the bcachefs apt source to {suite}.\n")
        rc = run_command(task, ["apt-get", "update"], env=ENV, no_input=True)
        task.write("Newer packages from it arrive through the Updates page. Going from snapshot back to release "
                   "doesn't downgrade what is installed.\n")
        return rc
    return task_response(start_task("bcachefs packages", work))


@bcachefs_bp.route("/api/modulebuild", methods=["PUT"])
@login_required
def put_modulebuild():
    """Saves how the module is built and installs the feature again, which
    switches the module over (and builds it in a container, if chosen)."""
    build = str((request.get_json(silent=True) or {}).get("build", ""))
    if build not in MODULE_BUILDS:
        return jsonify({"error": _("unknown module build")}), 400
    set_setting("bcachefs_modulebuild", build)

    def work(task):
        return update_in_task(FEATURE, task, note=f"Module build set to {build}; installing bcachefs again to apply it.")
    return task_response(start_task("bcachefs module", work))


@bcachefs_bp.route("/api/candidates")
@login_required
def api_candidates():
    return jsonify(candidates())


# --- Create ---

@bcachefs_bp.route("/api/create", methods=["POST"])
@login_required
def create():
    d = request.get_json(silent=True) or {}
    label = str(d.get("label", "")).strip()
    nocow, encrypted = bool(d.get("nocow")), bool(d.get("encrypted")) and not d.get("nocow")
    passphrase = str(d.get("passphrase", ""))
    autounlock, mount, boot = encrypted and bool(d.get("autounlock")), bool(d.get("mount", True)), bool(d.get("boot", True))
    try:
        replicas = int(d.get("replicas") or 1)
        timeout = int(d.get("missing_dev_timeout") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": _("replicas and timeout are numbers")}), 400
    compression, checksum = str(d.get("compression", "none")), str(d.get("checksum", "crc32c"))
    if label and not re.match(r"^[\w .-]{1,32}$", label):
        return jsonify({"error": _("label: up to 32 letters, numbers, spaces, dots and dashes")}), 400
    if compression not in COMPRESSION or checksum not in CHECKSUMS or not 1 <= replicas <= 4 or not 0 <= timeout <= 3600:
        return jsonify({"error": _("invalid option")}), 400
    if encrypted and len(passphrase) < 8:
        return jsonify({"error": _("use a passphrase of at least 8 characters")}), 400
    allowed = {c["device"] for c in candidates()} | {c["path"] for c in candidates()}
    # [(device, group label or "", failure domain)]
    plan = []
    groups = d.get("groups") or []
    if groups:
        for g in groups:
            name, domain = str(g.get("name", "")).strip(), str(g.get("failure_domain", "")).strip()
            if not NAME_RE.match(name) or (domain and not NAME_RE.match(domain)):
                return jsonify({"error": _("group and failure domain names: letters, numbers, dot, dash, underscore")}), 400
            for i, dev in enumerate(g.get("devices") or [], 1):
                plan.append((dev, f"{name}.{name}{i}", domain))
    else:
        plan = [(dev, "", "") for dev in d.get("devices") or []]
    devs = [p[0] for p in plan]
    if not devs:
        return jsonify({"error": _("choose at least one device")}), 400
    if len(set(devs)) != len(devs):
        return jsonify({"error": _("a device can only be used once")}), 400
    if any(dev not in allowed for dev in devs):
        return jsonify({"error": _("only empty, unused devices can be used")}), 400
    if len(devs) < replicas:
        return jsonify({"error": ngettext("%(num)s replica needs at least %(num)s device", "%(num)s replicas need at least %(num)s devices", replicas)}), 400
    targets = {}
    for t in ("foreground_target", "promote_target", "background_target"):
        v = str(d.get(t, "")).strip()
        if v and not NAME_RE.match(v):
            return jsonify({"error": _("%(field)s: a group name", field=t.replace('_', ' '))}), 400
        targets[t] = v
    fs_uuid = str(uuidlib.uuid4())

    def work(task):
        for dev in devs:
            if run_command(task, ["wipefs", "-a", dev], env=ENV, no_input=True):
                return 1
        cmd = ["bcachefs", "format", "--force", f"--uuid={fs_uuid}", f"--replicas={replicas}"]
        if label:
            cmd.append(f"--fs_label={label}")
        if d.get("erasure_code"):
            cmd.append("--erasure_code")
        cmd += [f"--{t}={v}" for t, v in targets.items() if v]
        if compression != "none":
            cmd.append(f"--compression={compression}")
        if checksum != "crc32c":
            cmd += [f"--data_checksum={checksum}", f"--metadata_checksum={checksum}"]
        if timeout:
            cmd.append(f"--missing_dev_timeout={timeout}")
        if nocow:
            cmd.append("--nocow")
        pfile = None
        if encrypted:
            fd, pfile = tempfile.mkstemp(prefix="bcachefs-")
            with os.fdopen(fd, "w") as f:
                f.write(passphrase)
            cmd += ["--encrypted", f"--passphrase_file={pfile}"]
        # Device options apply to the devices after them, so once any group
        # has a failure domain, each device gets one (empty resets it)
        any_domain = any(p[2] for p in plan)
        for dev, dlabel, domain in plan:
            if dlabel:
                cmd.append(f"--label={dlabel}")
            if any_domain:
                cmd.append(f"--failure_domain={domain}")
            cmd.append(dev)
        try:
            rc = run_command(task, cmd, env=ENV, no_input=True)
        finally:
            if pfile:
                os.unlink(pfile)
        if rc:
            return rc
        task.write(f"Created bcachefs filesystem {fs_uuid}.\n")
        if autounlock:
            _save_key(fs_uuid, passphrase)
            task.write("Saved the key for unlocking at boot.\n")
        if not mount:
            return 0
        _run("udevadm", "settle")
        if encrypted and _unlock(task, devs[0], passphrase):
            return 1
        return _mount(task, fs_uuid, devs, boot)
    return task_response(start_task(f"Create bcachefs {label or fs_uuid[:8]}", work))


# --- Mount, unlock, auto-unlock ---

@bcachefs_bp.route("/api/mount", methods=["POST"])
@login_required
def api_mount():
    d = request.get_json(silent=True) or {}
    fs = next((g for g in unmounted() if g["uuid"] == d.get("uuid")), None)
    if not fs:
        return jsonify({"error": _("no such unmounted filesystem")}), 404
    passphrase = str(d.get("passphrase", ""))

    def work(task):
        if fs["encrypted"]:
            if passphrase:
                if _unlock(task, fs["devices"][0], passphrase):
                    return 1
            elif fs["autounlock"]:
                if run_command(task, UNLOCK + ["-f", f"{KEYS_DIR}/{fs['uuid']}.key", fs["devices"][0]], env=ENV, no_input=True):
                    return 1
        return _mount(task, fs["uuid"], fs["devices"], bool(d.get("boot", True)))
    return task_response(start_task(f"Mount bcachefs {fs['label'] or fs['uuid'][:8]}", work))


@bcachefs_bp.route("/api/unmount", methods=["POST"])
@login_required
def api_unmount():
    d = request.get_json(silent=True) or {}
    try:
        fs = get_fs(str(d.get("uuid", "")))
    except LookupError as e:
        return jsonify({"error": str(e)}), 404

    def work(task):
        rc = run_command(task, ["umount", fs["mountpoint"]], env=ENV, no_input=True)
        if rc == 0:
            svc.note_mount("bcachefs", "/bcachefs/", fs["mountpoint"], on=False)
        if rc == 0 and d.get("boot_off") and fs["uuid"]:
            task.write("Removed from /etc/fstab.\n" if fstab_remove(fs["uuid"]) else
                       "Its /etc/fstab line wasn't added by ThothNAS, so it was left alone.\n")
        return rc
    return task_response(start_task(f"Unmount {fs['mountpoint']}", work))


@bcachefs_bp.route("/api/boot", methods=["POST"])
@login_required
def api_boot():
    d = request.get_json(silent=True) or {}
    uuid = str(d.get("uuid", ""))
    if not UUID_RE.match(uuid):
        return jsonify({"error": _("no such filesystem")}), 404
    if d.get("enabled"):
        mnt = next((f["mountpoint"] for f in filesystems() if f["uuid"] == uuid), _mountpoint(uuid))
        fstab_add(uuid, mnt)
        return jsonify({"ok": True})
    if not fstab_remove(uuid) and _fstab_line(uuid):
        return jsonify({"error": _("its /etc/fstab line wasn't added by ThothNAS; change it there")}), 400
    return jsonify({"ok": True})


@bcachefs_bp.route("/api/autounlock", methods=["POST"])
@login_required
def api_autounlock():
    d = request.get_json(silent=True) or {}
    uuid = str(d.get("uuid", ""))
    if not UUID_RE.match(uuid):
        return jsonify({"error": _("no such filesystem")}), 404
    if d.get("enabled"):
        if len(str(d.get("passphrase", ""))) < 1:
            return jsonify({"error": _("enter the passphrase")}), 400
        _save_key(uuid, str(d["passphrase"]))
    else:
        try:
            os.remove(f"{KEYS_DIR}/{uuid}.key")
        except FileNotFoundError:
            pass
    return jsonify({"ok": True})


# --- Usage and options ---

@bcachefs_bp.route("/api/fs/<uuid>/usage")
@login_required
def usage(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    _x, out, err = _run("bcachefs", "fs", "usage", "-h", fs["mountpoint"])
    report = out or err
    rc, rec, _x = _run("bcachefs", "reconcile", "status", fs["mountpoint"])
    if rc == 0 and rec.strip():
        report += "\n\n=== Reconcile status ===\n" + rec
    rc, fd, _x = _run("bcachefs", "fs", "failure-domains", "-h", fs["mountpoint"])
    return jsonify({"report": report, "failure_domains": fd if rc == 0 else "Needs a newer bcachefs-tools."})


OPTIONS = ("compression", "background_compression", "foreground_target", "background_target", "promote_target",
           "data_replicas", "write_degraded", "missing_dev_timeout")


@bcachefs_bp.route("/api/fs/<uuid>/options")
@login_required
def get_options(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    opts = {k: _choice(_read(f"{fs['sysfs']}/options/{k}")) for k in OPTIONS}
    for k in ("compression", "background_compression"):
        opts[k] = opts[k].split(":")[0] or "none"
    opts["groups"] = sorted({_read(f"{dev}/label") for dev in glob.glob(f"{fs['sysfs']}/dev-*")} - {"", "none"})
    return jsonify(opts)


@bcachefs_bp.route("/api/fs/<uuid>/options", methods=["PUT"])
@login_required
def set_options(uuid):
    """Written through sysfs; bcachefs saves them in the superblock and moves
    existing data to match in the background."""
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    d = request.get_json(silent=True) or {}
    errors = []
    for k in OPTIONS:
        v = str(d.get(k, "")).strip()
        if v == "":
            continue
        if not re.match(r"^[A-Za-z0-9_.:-]+$", v):
            return jsonify({"error": _("invalid value for %(name)s", name=k)}), 400
        try:
            with open(f"{fs['sysfs']}/options/{k}", "w") as f:
                f.write(v)
        except OSError:
            errors.append(f"{k}={v}")
    if errors:
        return jsonify({"error": _("not applied: %(options)s (targets must be existing group names)", options=', '.join(errors))}), 400
    return jsonify({"ok": True})


# --- Devices ---

def _super_members(text):
    fields = {"Label": "label", "Size": "size", "Durability": "durability", "State": "state",
              "Failure domain": "failure_domain", "Last device name": "lastdevice"}
    members, idx = {}, None
    for line in text.splitlines():
        m = re.match(r"^\s*Device\s+(\d+):", line)
        if m:
            idx = int(m.group(1))
            members[idx] = dict.fromkeys(fields.values(), "")
            continue
        m = re.match(r"^\s+([A-Za-z ]+?):\s*(.*?)\s*$", line)
        if idx is not None and m and m.group(1) in fields:
            members[idx][fields[m.group(1)]] = "" if m.group(2) == "(none)" else m.group(2)
    return members


def devices(fs) -> list:
    text = ""
    for dev in fs["devices"]:
        rc, out, _x = _run("bcachefs", "show-super", dev)
        if "External UUID:" in out:
            text = out
            break
    sb = _super_members(text)
    rows = []
    for slot in sorted(set(fs["members"]) | set(sb)):
        mem = sb.get(slot, {})
        online = slot in fs["members"]
        if online:
            base = f"{fs['sysfs']}/dev-{slot}"
            label = _choice(_read(f"{base}/label"))
            nbytes = (int(_read(f"{base}/nbuckets") or 0) * _human_size(_read(f"{base}/bucket_size")))
            row = {"device": fs["members"][slot], "state": _choice(_read(f"{base}/state")) or mem.get("state", ""),
                   "group": "" if label == "none" else label or mem.get("label", ""),
                   "size": nbytes or _human_size(mem.get("size", "")), "durability": _read(f"{base}/durability") or mem.get("durability", ""),
                   "failure_domain": _read(f"{base}/failure_domain") or mem.get("failure_domain", "")}
        else:
            last = mem.get("lastdevice", "")
            row = {"device": last if last.startswith("/") or not last else f"/dev/{last}", "state": "offline",
                   "group": mem.get("label", ""), "size": _human_size(mem.get("size", "")),
                   "durability": mem.get("durability", ""), "failure_domain": mem.get("failure_domain", "")}
        rows.append({"slot": slot, "online": online, **row})
    return rows


@bcachefs_bp.route("/api/fs/<uuid>/devices")
@login_required
def api_devices(uuid):
    try:
        return jsonify(devices(get_fs(uuid)))
    except LookupError as e:
        return jsonify({"error": str(e)}), 404


def _member(fs, device):
    for slot, dev in fs["members"].items():
        if os.path.realpath(dev) == os.path.realpath(device):
            return slot
    return None


@bcachefs_bp.route("/api/fs/<uuid>/devices", methods=["POST"])
@login_required
def add_device(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    d = request.get_json(silent=True) or {}
    dev, label, domain = str(d.get("device", "")), str(d.get("group", "")).strip(), str(d.get("failure_domain", "")).strip()
    if dev not in {c["device"] for c in candidates()} | {c["path"] for c in candidates()}:
        return jsonify({"error": _("only an empty, unused device can be added")}), 400
    if (label and not re.match(r"^[A-Za-z0-9_.-]+$", label)) or (domain and not NAME_RE.match(domain)):
        return jsonify({"error": _("group and failure domain names: letters, numbers, dot, dash, underscore")}), 400

    def work(task):
        if run_command(task, ["wipefs", "-a", dev], env=ENV, no_input=True):
            return 1
        cmd = ["bcachefs", "device", "add", "--force"] + ([f"--label={label}"] if label else []) + [fs["mountpoint"], dev]
        if run_command(task, cmd, env=ENV, no_input=True):
            return 1
        # device add takes --failure_domain but doesn't apply it
        if domain:
            new = get_fs(uuid)
            slot = _member(new, dev)
            if slot is not None:
                return _set_domain(task, new, slot, domain)
        return 0
    return task_response(start_task(f"Add {dev} to {fs['label'] or uuid[:8]}", work))


def _set_domain(task, fs, slot, domain) -> int:
    try:
        with open(f"{fs['sysfs']}/dev-{slot}/failure_domain", "w") as f:
            f.write(domain + "\n")
        task.write(f"Failure domain of device {slot}: {domain or '(its own)'}\n")
        return 0
    except OSError:
        return run_command(task, ["bcachefs", "set-fs-option", f"--failure_domain={domain}", f"--dev-idx={slot}",
                                  fs["members"][slot]], env=ENV, no_input=True)


def _grown(fs) -> list:
    """[(slot, device, buckets now, buckets the device has room for)] of the
    online members whose device has grown by a bucket or more."""
    out = []
    for slot, dev in fs["members"].items():
        base = f"{fs['sysfs']}/dev-{slot}"
        try:
            kname = os.path.basename(os.readlink(f"{base}/block"))
            nbuckets = int(_read(f"{base}/nbuckets") or 0)
            room = int(_read(f"{SYS_BLOCK}/{kname}/size") or 0) * 512 // _human_size(_read(f"{base}/bucket_size"))
        except (OSError, ValueError, ZeroDivisionError):
            continue
        if nbuckets and room > nbuckets:
            out.append((slot, dev, nbuckets, room))
    return out


def grow(fs, write) -> int:
    """Grow the filesystem onto the new space of members whose disk (an LVM
    volume, a virtual disk, a partition) was enlarged; the others are left
    alone, so this is safe to run at any time."""
    grown = _grown(fs)
    if not grown:
        write("Every device is already used to its end; nothing to grow.\n")
        return 0
    rc = 0
    for slot, dev, before, room in grown:
        write(f"Device {slot} ({dev}): {before} of {room} buckets in use\n")
        rc = _stream(["bcachefs", "device", "resize", dev], write) or rc
    return rc


@bcachefs_bp.route("/api/fs/<uuid>/grow", methods=["POST"])
@login_required
def api_grow(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    return task_response(start_task(f"Grow {fs['label'] or uuid[:8]}", lambda task: grow(fs, task.write)))


def _state_token(state):
    """Newer tools renamed the "failed" state "evacuating"."""
    if state != "evacuating":
        return state
    _x, out, err = _run("bcachefs", "device", "set-state", "--help")
    return "evacuating" if "evacuating" in (out + err) else "failed"


@bcachefs_bp.route("/api/fs/<uuid>/devices/<int:slot>/<action>", methods=["POST"])
@login_required
def device_action(uuid, slot, action):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    d = request.get_json(silent=True) or {}
    rows = {r["slot"]: r for r in devices(fs)}
    if slot not in rows:
        return jsonify({"error": _("no such device")}), 404
    online = slot in fs["members"]
    dev = fs["members"].get(slot) or rows[slot]["device"]
    if action == "remove":
        cmd = ["bcachefs", "device", "remove"] + (["--force"] if d.get("force") else []) + \
              ([dev] if online else [str(slot), fs["mountpoint"]])
    elif action == "evacuate" and online:
        cmd = ["bcachefs", "device", "evacuate", dev]
    elif action == "state" and online:
        state = str(d.get("state", ""))
        if state not in DEVICE_STATES:
            return jsonify({"error": _("unknown state")}), 400
        token = _state_token(state)
        cmd = ["bcachefs", "device", "set-state"] + (["--force"] if token in ("failed", "evacuating", "spare") else []) + [token, dev]
    elif action == "online" and not online:
        cmd = ["bcachefs", "device", "online", dev]
    elif action == "offline" and online:
        cmd = ["bcachefs", "device", "offline"] + (["--force"] if d.get("force") else []) + [dev]
    elif action == "domain" and online:
        domain = str(d.get("failure_domain", "")).strip()
        if domain and not NAME_RE.match(domain):
            return jsonify({"error": _("failure domain: letters, numbers, dot, dash, underscore")}), 400
        return task_response(start_task(f"Failure domain of {dev}", lambda task: _set_domain(task, fs, slot, domain)))
    else:
        return jsonify({"error": _("not possible for this device")}), 400
    return task_response(start_task(f"{action.capitalize()} {dev}", lambda task: run_command(task, cmd, env=ENV, no_input=True)))


# --- Subvolumes and snapshots ---

def subvolumes(fs) -> list:
    mnt = fs["mountpoint"].rstrip("/")
    rc, out, _x = _run("bcachefs", "subvolume", "list", "--json", "--recursive", "--snapshots", fs["mountpoint"])
    try:
        data = json.loads(out) if rc == 0 else None
    except ValueError:
        data = None
    rows = []
    if isinstance(data, list):
        # --recursive puts nested subvolumes in their parent's "children",
        # with paths relative to it
        def walk(items, parent=""):
            for sv in items:
                if not isinstance(sv, dict):
                    continue
                path = str(sv.get("path") or sv.get("name") or "").strip()
                if path == mnt or path.startswith(mnt + "/"):
                    path = path[len(mnt):]
                elif parent:
                    path = f"{parent}/{path}"
                path = path.strip("/")
                yield path, sv
                if isinstance(sv.get("children"), list):
                    yield from walk(sv["children"], path)
        for path, sv in walk(data):
            if not path:
                continue
            flags = sv.get("flags") or []
            if isinstance(flags, str):
                flags = re.split(r"[\s,|]+", flags)
            elif isinstance(flags, dict):
                flags = [k for k, v in flags.items() if v]
            flags = [str(f).lower() for f in flags]
            usage = sv.get("sectors")
            usage = int(usage) * 512 if isinstance(usage, (int, float)) else next(
                (int(sv[k]) for k in ("usage", "disk_usage", "size", "bytes") if isinstance(sv.get(k), (int, float))), None)
            rows.append({"path": f"{mnt}/{path}", "relpath": path, "usage": usage,
                         "snapshot": bool(sv.get("snapshot") or sv.get("snapshot_parent") or "snapshot" in flags
                                          or path.startswith(".snapshots/")),
                         "readonly": bool(sv.get("ro") or sv.get("readonly") or {"ro", "readonly", "read_only"} & set(flags))})
        return rows
    # Older tools: top-level folders and .snapshots/<subvolume>/<snapshot>
    for e in sorted(os.listdir(mnt)) if os.path.isdir(mnt) else []:
        if not e.startswith(".") and os.path.isdir(f"{mnt}/{e}"):
            rows.append({"path": f"{mnt}/{e}", "relpath": e, "usage": None, "snapshot": False, "readonly": False})
    for p in sorted(glob.glob(f"{mnt}/.snapshots/*/*")):
        if os.path.isdir(p):
            rows.append({"path": p, "relpath": p[len(mnt) + 1:], "usage": None, "snapshot": True, "readonly": False})
    return rows


@bcachefs_bp.route("/api/fs/<uuid>/subvolumes")
@login_required
def api_subvolumes(uuid):
    try:
        return jsonify(subvolumes(get_fs(uuid)))
    except LookupError as e:
        return jsonify({"error": str(e)}), 404


def _inside(fs, path) -> bool:
    m = os.path.realpath(fs["mountpoint"])
    return os.path.realpath(path).startswith(m + "/")


@bcachefs_bp.route("/api/fs/<uuid>/subvolumes", methods=["POST"])
@login_required
def create_subvolume(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    d = request.get_json(silent=True) or {}
    parent = os.path.normpath(str(d.get("parent") or fs["mountpoint"]))
    name = str(d.get("name", "")).strip()
    if not NAME_RE.match(name) or not (parent == os.path.realpath(fs["mountpoint"]) or _inside(fs, parent)) or not os.path.isdir(parent):
        return jsonify({"error": _("choose a folder on this filesystem and a name (letters, numbers, dot, dash, underscore)")}), 400
    rc, out, err = _run("bcachefs", "subvolume", "create", os.path.join(parent, name))
    return jsonify({"ok": True}) if rc == 0 else (jsonify({"error": (err or out).strip()}), 400)


@bcachefs_bp.route("/api/fs/<uuid>/subvolumes/delete", methods=["POST"])
@login_required
def delete_subvolume(uuid):
    """bcachefs itself refuses a path that isn't a subvolume, so this never
    deletes ordinary folders."""
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    path = str((request.get_json(silent=True) or {}).get("path", ""))
    if not _inside(fs, path):
        return jsonify({"error": _("not a subvolume of this filesystem")}), 400
    return task_response(start_task(f"Delete {path}", lambda task: run_command(
        task, ["bcachefs", "subvolume", "delete", os.path.realpath(path)], env=ENV, no_input=True)))


def snapshot(source, prefix, readonly, write) -> tuple:
    """Snapshot source into <mount>/.snapshots/<relpath>/<prefix>-<time>.
    Returns (rc, snapshot folder)."""
    fs = _mount_for(os.path.realpath(source))
    if not fs:
        write(f"No mounted bcachefs filesystem holds {source}\n")
        return 1, ""
    mnt = fs["mountpoint"].rstrip("/")
    rel = os.path.realpath(source)[len(os.path.realpath(mnt)):].strip("/") or "root"
    snapdir = f"{mnt}/{snapshots.SNAPDIR}/{rel}"
    new = not os.path.isdir(snapdir)
    os.makedirs(snapdir, exist_ok=True)
    snapshots.flush_write_cache(source, write)
    dest = f"{snapdir}/{snapshots.snap_name(prefix)}"
    write(f"{datetime.now().isoformat(timespec='seconds')}: snapshot {source} -> {dest}\n")
    rc = _stream(["bcachefs", "subvolume", "snapshot"] + (["-r"] if readonly else []) + [source, dest], write)
    if new and rc == 0:
        snapshots.snapdir_created(write)
    return rc, snapdir


@bcachefs_bp.route("/api/fs/<uuid>/snapshot", methods=["POST"])
@login_required
def snapshot_now(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    d = request.get_json(silent=True) or {}
    source = str(d.get("path") or fs["mountpoint"])
    if not (os.path.realpath(source) == os.path.realpath(fs["mountpoint"]) or _inside(fs, source)):
        return jsonify({"error": _("not on this filesystem")}), 400
    return task_response(start_task(f"Snapshot {source}", lambda task: snapshot(source, "manual", bool(d.get("readonly")), task.write)[0]))


# --- Damage ---

def _damage_supported() -> bool:
    return _run("bcachefs", "damage", "--help")[0] == 0


@bcachefs_bp.route("/api/fs/<uuid>/damage")
@login_required
def damage(uuid):
    try:
        fs = get_fs(uuid)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    if not _damage_supported():
        return jsonify({"supported": False, "entries": []})
    rc, out, err = _run("bcachefs", "damage", "ls", "-R", fs["mountpoint"], timeout=300)
    if rc:
        return jsonify({"error": (err or out).strip()}), 400
    entries = []
    for line in out.splitlines():
        if not line.strip():
            continue
        m = re.match(r"^(.+): ([a-z0-9_]+(?: [a-z0-9_]+)*)$", line)
        path, errs = (m.group(1), m.group(2)) if m else (line, "")
        # A name that itself ends in ": word" parses as an error; the
        # filesystem says which it is
        if m and not os.path.lexists(f"{fs['mountpoint']}/{path}") and os.path.lexists(f"{fs['mountpoint']}/{line}"):
            path, errs = line, ""
        entries.append({"path": path, "errors": errs})
    return jsonify({"supported": True, "entries": entries})


def _damage_path(fs, rel):
    mnt = os.path.realpath(fs["mountpoint"])
    p = os.path.realpath(f"{mnt}/{str(rel).lstrip('/')}")
    if p != mnt and not p.startswith(mnt + "/"):
        raise ValueError(_("outside the filesystem"))
    return p


@bcachefs_bp.route("/api/fs/<uuid>/damage/<action>", methods=["POST"])
@login_required
def damage_action(uuid, action):
    try:
        fs = get_fs(uuid)
        path = _damage_path(fs, (request.get_json(silent=True) or {}).get("path", ""))
    except (LookupError, ValueError) as e:
        return jsonify({"error": str(e)}), 400
    if action == "details":
        return task_response(start_task(f"Damage of {path}", lambda task: run_command(task, ["bcachefs", "damage", path], env=ENV, no_input=True)))
    if action == "clear":
        rc, out, err = _run("bcachefs", "damage", "clear", path)
    elif action == "clear-all":
        rc, out, err = _run("bcachefs", "damage", "clear", "-R", fs["mountpoint"])
    else:
        return jsonify({"error": _("unknown action")}), 400
    return jsonify({"ok": True}) if rc == 0 else (jsonify({"error": (err or out).strip()}), 400)


# --- Scheduled jobs: snapshots and scrubs ---

def _stream(cmd, write) -> int:
    write(f"$ {' '.join(cmd)}\n")
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, stdin=subprocess.PIPE, env=ENV,
                             start_new_session=True)
    except OSError as e:
        write(f"{e}\n")
        return 127
    p.stdin.close()
    attach(p)
    for line in p.stdout:
        write(line)
    rc = p.wait()
    detach(p)
    return rc


def _job_output(kind, job, func, write) -> int:
    """Run func(write), keeping the output for the log file and email."""
    lines = []

    def both(text):
        lines.append(text)
        write(text)
    rc = func(both)
    text = "".join(lines)
    try:
        with open(svc.private_log(LOG_FILE), "a") as f:
            f.write(text)
    except OSError:
        pass
    if job["email"] == "always" or (job["email"] == "onerror" and rc != 0):
        subject = f"bcachefs {kind}" + (f" - {job['comment']}" if job.get("comment") else "") + (" (failed)" if rc else "")
        notify.send("job", subject, text, level="error" if rc else "info")
    return rc


def run_snapshot_job(job, write) -> int:
    def work(w):
        rc, snapdir = snapshot(job["subvolume"], job["prefix"], bool(job["readonly"]), w)
        if rc:
            return rc
        prefix = job["prefix"]

        def own():
            return [e for e in os.listdir(snapdir) if snapshots.stamp_of(e, prefix)]

        def delete(name):
            # Never removes anything that isn't a snapshot: bcachefs refuses
            w(f"Pruning {snapdir}/{name}\n")
            return _stream(["bcachefs", "subvolume", "delete", f"{snapdir}/{name}"], w)
        rc = snapshots.prune(own(), prefix, job["retention"], job["retention_unit"], job.get("min_free") or 0,
                             lambda: snapshots.fs_free_pct(snapdir), delete, w)
        w(f"Done: {len(own())} snapshot(s) with prefix {prefix} in {snapdir}.\n")
        return rc
    return _job_output("snapshot", job, work, write)


def run_scrub_job(job, write) -> int:
    def work(w):
        try:
            fs = get_fs(job["fs_uuid"])
        except LookupError as e:
            w(f"{e}\n")
            return 1
        w(f"{datetime.now().isoformat(timespec='seconds')}: scrub {fs['mountpoint']}\n")
        # Through the mount point: a device path scrubs only that member
        rc = _stream(["bcachefs", "scrub", fs["mountpoint"]], w)
        if rc or not _damage_supported():
            return rc
        # What scrub couldn't repair is recorded as damaged
        r, out, err = _run("bcachefs", "damage", "ls", "-R", fs["mountpoint"], timeout=600)
        if r == 0 and out.strip():
            w("Damaged files recorded:\n" + out)
            return 2
        w("No damaged files recorded.\n")
        return 0
    return _job_output("scrub", job, work, write)


def run_scheduled(kind, job_id, write) -> int:
    table = {"bcachefs-snapshot": "bcachefs_snapshot_jobs", "bcachefs-scrub": "bcachefs_scrub_jobs"}[kind]
    with get_db() as conn:
        row = conn.execute(f"SELECT * FROM {table} WHERE id = ?", (job_id,)).fetchone()
    if not row:
        write(f"{kind} job {job_id} not found\n")
        return 1
    return (run_snapshot_job if kind == "bcachefs-snapshot" else run_scrub_job)(dict(row), write)


def cron_jobs() -> list:
    """(cron, kind, id) of enabled jobs, for scheduler.sync_cron()."""
    out = []
    try:
        with get_db() as conn:
            for table, kind in (("bcachefs_snapshot_jobs", "bcachefs-snapshot"), ("bcachefs_scrub_jobs", "bcachefs-scrub")):
                for r in conn.execute(f"SELECT id, cron FROM {table} WHERE enabled = 1"):
                    if valid_cron(r["cron"]):
                        out.append((r["cron"], kind, r["id"]))
    except sqlite3.OperationalError as e:
        if "no such table" not in str(e):  # as in snapshots.cron_jobs()
            raise
    return out


JOB_TABLES = {"snapshot": "bcachefs_snapshot_jobs", "scrub": "bcachefs_scrub_jobs"}


def _job_values(kind, d):
    v = {"cron": str(d.get("cron", "")).strip(), "enabled": 1 if d.get("enabled", True) else 0,
         "email": str(d.get("email", "never")), "comment": str(d.get("comment", "")).strip()[:200]}
    if not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    if v["email"] not in ("never", "always", "onerror"):
        raise ValueError(_("unknown email choice"))
    if kind == "scrub":
        v["fs_uuid"] = str(d.get("fs_uuid", ""))
        if not UUID_RE.match(v["fs_uuid"]):
            raise ValueError(_("choose a filesystem"))
    else:
        v.update(snapshots.retention_values(d))
        v.update({"subvolume": os.path.normpath(str(d.get("subvolume", ""))), "readonly": 1 if d.get("readonly") else 0})
        if not _mount_for(os.path.realpath(v["subvolume"])):
            raise ValueError(_("the subvolume must be on a mounted bcachefs filesystem"))
    return v


@bcachefs_bp.route("/api/jobs/<kind>")
@login_required
def list_jobs(kind):
    if kind not in JOB_TABLES:
        return jsonify({"error": _("unknown job kind")}), 404
    with get_db() as conn:
        return jsonify([dict(r) for r in conn.execute(f"SELECT * FROM {JOB_TABLES[kind]} ORDER BY id")])


@bcachefs_bp.route("/api/jobs/<kind>", methods=["POST"])
@bcachefs_bp.route("/api/jobs/<kind>/<int:job_id>", methods=["PUT"])
@login_required
def save_job(kind, job_id=None):
    if kind not in JOB_TABLES:
        return jsonify({"error": _("unknown job kind")}), 404
    try:
        v = _job_values(kind, request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    table = JOB_TABLES[kind]
    with get_db() as conn:
        if job_id:
            update_row(conn, table, job_id, v)
        else:
            insert_row(conn, table, v)
    sync_cron()
    return jsonify({"ok": True})


@bcachefs_bp.route("/api/jobs/<kind>/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(kind, job_id):
    if kind not in JOB_TABLES:
        return jsonify({"error": _("unknown job kind")}), 404
    with get_db() as conn:
        conn.execute(f"DELETE FROM {JOB_TABLES[kind]} WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@bcachefs_bp.route("/api/jobs/<kind>/<int:job_id>/run", methods=["POST"])
@login_required
@operate
def run_job(kind, job_id):
    if kind not in JOB_TABLES:
        return jsonify({"error": _("unknown job kind")}), 404
    return task_response(start_task(f"bcachefs {kind} job", lambda task: run_scheduled(f"bcachefs-{kind}", job_id, task.write)))


@bcachefs_bp.route("/api/log")
@login_required
def log():
    return jsonify({"log": svc.tail(LOG_FILE, 300)})

# Folders this section uses (svc.path_users)
svc.register_paths("bcachefs", "/bcachefs/", svc.paths_query("SELECT 'snapshot job', subvolume FROM bcachefs_snapshot_jobs"))


def _fstab_mounts():
    """Mount points of ThothNAS's own (marked) bcachefs lines in /etc/fstab."""
    try:
        with open(FSTAB) as f:
            return [("filesystem", line.split()[1]) for line in f
                    if FSTAB_MARK in line and not line.lstrip().startswith("#") and len(line.split()) > 1]
    except OSError:
        return []


svc.register_mounts("bcachefs", "/bcachefs/", _fstab_mounts)
