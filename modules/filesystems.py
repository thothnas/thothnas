#!/usr/bin/env python3
"""Filesystem lifecycle management - ext4, xfs, btrfs, zfs, bcachefs"""

import glob
import os
import re
import json
import logging
import shutil
import stat
import threading
from flask import Blueprint, render_template, request, jsonify

from auth import login_required
from db import get_db
from i18n import N_, gettext as _
from ansible_runner import run_playbook
from restore import register_apply, result_rc
from tasks import run_command, start_task, task_response
from modules import svc

logger = logging.getLogger(__name__)
filesystems_bp = Blueprint("filesystems", __name__)

SUPPORTED_FS = ["ext4", "xfs", "btrfs", "zfs", "bcachefs"]

# A second click while a slow mount runs must not mount it again on top
_mount_lock = threading.Lock()


def _run(*args, timeout=30, input=None) -> dict:
    rc, out, err = svc.capture(args, timeout=timeout, input=input)
    return {"ok": rc == 0, "stdout": out.strip(), "stderr": err.strip(), "rc": rc}


def _tree(device: str = "") -> list:
    r = _run("lsblk", "-J", "-o", "NAME,PATH,SIZE,TYPE,FSTYPE,MOUNTPOINT,MOUNTPOINTS,LABEL,UUID,MODEL,VENDOR,"
             "SERIAL,HOTPLUG,RM,RO,STATE,PARTTYPE", *([device] if device else []))
    if not r["ok"]:
        return []
    try:
        return json.loads(r["stdout"]).get("blockdevices", [])
    except Exception:
        return []


def _lsblk(device: str = "") -> list:
    devices = _tree(device)
    # zram is memory (swap, the write cache), not storage to format or mount
    devices = [d for d in devices if not (d.get("name") or "").startswith("zram")]
    _drop_stale_signatures(devices)
    from modules import blockdev
    for d in devices:
        d["usb"] = blockdev.usb(d.get("path") or f"/dev/{d.get('name')}")
    _mark_busy(devices)
    return devices


# A hybrid installer image (a USB stick) holds a filesystem on the whole disk
# as well as on its partitions, and both are real
_WHOLE_DISK_IMAGES = ("iso9660", "udf")


def _drop_stale_signatures(devices: list):
    """A disk formatted whole and partitioned afterwards keeps the old
    filesystem's signature (btrfs at 64K, say), and lsblk reports it beside the
    partitions'. It isn't there to mount: the partitions are."""
    for d in devices:
        if d.get("fstype") and d.get("fstype") not in _WHOLE_DISK_IMAGES \
                and any(c.get("type") == "part" for c in d.get("children") or []):
            d["stale_fstype"] = d["fstype"]
            d["fstype"] = d["uuid"] = d["label"] = None


_HOLDER_KINDS = {"lvm": "LVM", "crypt": "encrypted (LUKS)", "dm": "device-mapper", "mpath": "multipath"}


# Partitions a computer starts from: BIOS boot, PReP, EFI and extended boot, by
# GPT type, and PReP and EFI by MBR type. They're often not mounted, and the
# first two have no filesystem
_BOOT_PARTS = {"21686148-6449-6e6f-744e-656564454649", "9e1a2d38-c612-4316-aa26-8b49521e5a8b",
               "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "bc13c2ff-59e6-4262-a352-b275fd6f7172", "0x41", "0xef"}
_BOOT_MOUNTS = {"/", "/boot", "/boot/efi", "/efi"}


def _is_boot_part(d) -> bool:
    return d.get("type") == "part" and (d.get("parttype") or "").lower() in _BOOT_PARTS


def _own_disk(d) -> list:
    """The lsblk tree of the disk a partition is on, for one listed by itself."""
    name = os.path.basename(os.path.dirname(os.path.realpath(os.path.join(SYS_BLOCK, d.get("name") or "-"))))
    return _tree(f"/dev/{name}") if os.path.exists(os.path.join(SYS_BLOCK, name)) else []


def _mark_busy(devices: list):
    """Set "busy" on each device to why it can't be formatted or wiped ("" if
    it can). lsblk lists partitions and whatever sits on top of a device (RAID,
    LVM, LUKS) as its children, so a disk is busy when anything on it is.
    When mounted filesystems are all that's in the way, "mounts" lists them,
    so they can be unmounted for it."""
    # A multi-device btrfs or bcachefs shows its mount on one member only, but
    # every member has the filesystem's UUID
    r = _run("findmnt", "-rn", "-o", "UUID,TARGET")
    mounted, boot_uuids = {}, set()
    for line in r["stdout"].splitlines() if r["ok"] else []:
        uuid, _sep, target = line.partition(" ")
        if uuid and target in _BOOT_MOUNTS:
            boot_uuids.add(uuid)
        if uuid and target:
            mounted.setdefault(uuid, target.replace("\\x20", " "))
    r = _run("zpool", "list", "-H", "-o", "name")
    pools = set(r["stdout"].split()) if r["ok"] else set()
    # lsblk doesn't show what's mounted from a pool, on its disks
    r = _run("findmnt", "-rn", "-t", "zfs", "-o", "SOURCE,TARGET") if pools else {"ok": False}
    boot_pools = {line.split("/")[0] for line in r["stdout"].splitlines()
                  if line.partition(" ")[2] in _BOOT_MOUNTS} if r["ok"] else set()
    from modules import blockdev
    shared = blockdev.exported()

    def starts(d) -> bool:
        """Whether the running system is on d or anything on top of it."""
        return (any(m in _BOOT_MOUNTS for m in d.get("mountpoints") or []) or d.get("uuid") in boot_uuids
                or d.get("fstype") == "zfs_member" and d.get("label") in boot_pools
                or any(starts(c) for c in d.get("children") or []))

    def own(d, top, system_disk) -> tuple:
        """(reason, the mount points to unmount for it, or None if that won't do)"""
        name = d.get("path") or d.get("name")
        mps = [m for m in d.get("mountpoints") or [] if m]
        system = [m for m in mps if m != "[SWAP]" and os.path.realpath(m) in SYSTEM_MOUNTS]
        if system:
            d["system"] = True
            return _("%(name)s holds the running system (%(mount)s)", name=name, mount=system[0]), None
        # Only of the disk this system is on: another disk's is free to go
        if system_disk and _is_boot_part(d):
            return _("%(name)s is needed to start this system", name=name), None
        if "[SWAP]" in mps:
            return _("%(name)s is in use as swap", name=name), None
        # Another machine's disk: formatting it, or mounting what's on it, corrupts it
        kname = os.path.basename(os.path.realpath(name if name.startswith("/") else f"/dev/{name}"))
        if kname in shared:
            return shared[kname], None
        # LVM, LUKS and RAID devices stay in the way after unmounting
        held = not top and d.get("type") != "part"
        if mps or d.get("uuid") in mounted:
            return (f"{name} is mounted at {mps[-1] if mps else mounted[d['uuid']]}; unmount it first",
                    None if held else mps or [mounted[d["uuid"]]])
        if d.get("fstype") == "zfs_member" and d.get("label") in pools:
            return _("%(name)s is part of the imported ZFS pool %(label)s; export the pool first", name=name, label=d['label']), None
        if held:
            kind = "RAID" if d.get("type", "").startswith("raid") else _HOLDER_KINDS.get(d.get("type"), d.get("type"))
            return _("Used by the %(kind)s device %(name)s; remove or stop that first", kind=kind, name=name), None
        return "", []

    def walk(d, top, system_disk) -> tuple:
        children = d.get("children") or []
        found = [own(d, top, system_disk)] + [walk(c, False, system_disk) for c in children]
        reasons = [r for r, _kind in found]
        # Name the system if it's anywhere below, else the first reason found
        system = next((c["busy"] for c in children if c.get("system")), "") if not d.get("system") else reasons[0]
        d["system"] = bool(system)
        d["busy"] = system or next((x for x in reasons if x), "")
        mounts = None if any(m is None for _r, m in found) else sorted({p for _r, m in found for p in m})
        d["mounts"] = mounts if d["busy"] and mounts else []
        return d["busy"], mounts

    for d in devices:
        walk(d, True, any(starts(x) for x in (_own_disk(d) if _is_boot_part(d) else [d])))


# Kernel/virtual filesystems that aren't storage. Only used when findmnt is too
# old (util-linux < 2.39) for --real, which applies the same idea itself.
_PSEUDO_FS = {
    "autofs", "binfmt_misc", "bpf", "cgroup", "cgroup2", "configfs", "debugfs",
    "devpts", "devtmpfs", "efivarfs", "fusectl", "hugetlbfs", "mqueue", "nfsd",
    "nsfs", "overlay", "proc", "pstore", "ramfs", "rpc_pipefs", "securityfs",
    "sysfs", "tmpfs", "tracefs",
}


# The write cache's own mounts (its workspace, the folders it shows from disk
# beneath it and the overlays over the cached folders) are its workings, not
# storage, and never to be unmounted from here
_WRITECACHE_CONFIG = "/etc/thothnas/writecache.json"  # writecache.CONFIG
_WRITECACHE_RAM = "/run/tn-writecache"  # writecache.RAM_ROOT


def _writecache_roots() -> list:
    """The write cache's workspaces, each ending in "/": the RAM one, and
    the folder on a disk when it uses one."""
    roots = [_WRITECACHE_RAM]
    try:
        with open(_WRITECACHE_CONFIG) as f:
            root = json.load(f).get("workspace_root")
        if isinstance(root, str) and root.startswith("/") and os.path.normpath(root) != "/":
            roots.append(root)
    except (OSError, ValueError, AttributeError):
        pass
    return [os.path.normpath(r) + "/" for r in roots]


def _writecache_mount(e, roots) -> bool:
    target = os.path.normpath(e.get("target") or "") + "/"
    # Beneath a workspace; a folder workspace itself may be a data disk's mount
    if target == _WRITECACHE_RAM + "/" or any(target.startswith(r) and target != r for r in roots):
        return True
    opts = e.get("options") or ""
    return e.get("fstype") == "overlay" and any(f"upperdir={r}" in opts for r in roots)


# Mounts the running system depends on: never offered for unmounting
SYSTEM_MOUNTS = {
    "/", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/var/lib", "/var/log",
    "/home", "/opt", "/tmp",
}


def _is_system_mount(target: str) -> bool:
    """True if target (a mountpoint or a device) is or holds a system mount."""
    if target.startswith("/dev/"):
        r = _run("findmnt", "-rn", "-o", "TARGET", "-S", target)
        targets = r["stdout"].splitlines() if r["ok"] else []
    else:
        targets = [target]
    # realpath, like umount itself: "//" and symlinks resolve to the real mount
    return any(os.path.realpath(t) in SYSTEM_MOUNTS for t in targets)


def _mounts() -> list:
    """Mounted storage filesystems, one row per mount point.

    Uses findmnt rather than df: df shows each filesystem only once, so a
    pool that is also bind-mounted elsewhere (e.g. under /export for NFS) can
    vanish from its output.
    """
    cols = ("-l", "-J", "-o", "SOURCE,FSTYPE,OPTIONS,SIZE,USED,AVAIL,USE%,TARGET")
    r = _run("findmnt", "--real", *cols)
    real = r["ok"]
    if not real:
        r = _run("findmnt", *cols)
        if not r["ok"]:
            return []
    try:
        entries = json.loads(r["stdout"]).get("filesystems", [])
    except ValueError:
        return []
    rows, wc_roots = [], _writecache_roots()
    for e in entries:
        if not real and e.get("fstype") in _PSEUDO_FS:
            continue
        if _writecache_mount(e, wc_roots):
            continue
        rows.append({
            "source": e.get("source") or "", "fstype": e.get("fstype") or "",
            "size": e.get("size"), "used": e.get("used"), "avail": e.get("avail"),
            "use_pct": e.get("use%"), "mountpoint": e.get("target") or "",
            "options": e.get("options") or "", "system": _is_system_mount(e.get("target") or ""),
        })
    _add_origins(rows)
    return rows


# --- Who set up each mount ---
# Mounts a section registered (svc.register_mounts) are ThothNAS's. For the
# rest, systemd says where they come from: it has a .mount unit for every
# entry in the mount table, generated from /etc/fstab (SourcePath), written as
# a unit file (FragmentPath), or with neither for a mount typed at the console.

# Mounts of other software (containers, snaps, desktop sessions), not storage
# that was set up on purpose
_OTHER_FS = {"squashfs", "overlay", "nsfs", "autofs", "fuse.lxcfs", "fuse.snapfuse", "fuse.portal", "fuse.gvfsd-fuse"}
_OTHER_DIRS = ("/var/lib/docker/", "/var/lib/containers/", "/var/lib/lxcfs/", "/run/", "/snap/", "/var/snap/")
# Kept so a line taken over by ThothNAS can still be found
FSTAB_ADOPTED = "# moved to ThothNAS (Filesystems > fstab):"


def _unit_props(units) -> dict:
    """{unit: its systemctl show properties} for the units that exist."""
    if not units:
        return {}
    r = _run("systemctl", "show", "-p", "Id,FragmentPath,SourcePath,UnitFileState", "--", *units)
    props = {}
    for block in r["stdout"].split("\n\n") if r["ok"] else []:
        p = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if p.get("Id"):
            props[p["Id"]] = p
    return props


def _mount_units(mountpoints) -> dict:
    """{mount point: properties of its .mount unit}."""
    r = _run("systemd-escape", "--path", "--suffix=mount", *mountpoints) if mountpoints else {"ok": False}
    names = r["stdout"].split() if r["ok"] else []
    if len(names) != len(mountpoints):
        return {}
    props = _unit_props(names)
    return {mp: props.get(n, {}) for mp, n in zip(mountpoints, names)}


def _fstab_boot(line) -> bool:
    f = line.split()
    return len(f) < 4 or "noauto" not in f[3].split(",")


def _origin(m, unit, fstab_lines) -> dict:
    """Where a mount ThothNAS doesn't own comes from: kind (fstab, unit,
    generator, transient or manual), detail and whether it is back after a
    reboot."""
    frag, src, mp = unit.get("FragmentPath", ""), unit.get("SourcePath", ""), m["mountpoint"]
    if mp in fstab_lines:
        return {"kind": "fstab", "detail": fstab_lines[mp], "boot": _fstab_boot(fstab_lines[mp])}
    if frag.startswith("/run/systemd/transient/"):
        return {"kind": "transient", "detail": frag, "boot": False}
    if frag and not frag.startswith("/run/systemd/generator"):
        return {"kind": "unit", "detail": frag, "boot": unit.get("UnitFileState") == "enabled"}
    # A unit systemd made up only because it found the mount in the table
    if not frag and src in ("", "/proc/self/mountinfo"):
        return {"kind": "manual", "detail": "", "boot": False}
    return {"kind": "generator", "detail": src or frag, "boot": True}


def _resolve(device) -> str:
    """The kernel device behind a /dev path or UUID=/LABEL=..., or ""."""
    key, _, value = device.partition("=")
    if key in ("UUID", "LABEL", "PARTUUID", "PARTLABEL") and value:
        device = f"/dev/disk/by-{key.lower()}/{value}"
    return os.path.realpath(device) if device.startswith("/dev/") and os.path.exists(device) else ""


def _add_origins(rows):
    """Adds owner (the section that keeps it), origin (for the rest, see
    _origin), bind and drift (mounted from another device than its fstab
    entry says) to each _mounts() row."""
    owners = svc.mount_owners()
    with get_db() as conn:
        entries = {os.path.normpath(r["mountpoint"]): r["device"]
                   for r in conn.execute("SELECT device, mountpoint FROM fs_mounts WHERE enabled = 1")}
    fstab_lines = _fstab_outside()
    for r in rows:
        mp = os.path.normpath(r["mountpoint"]) if r["mountpoint"] else ""
        r["owner"], r["origin"], r["drift"] = owners.get(mp), None, ""
        r["bind"] = r["source"].endswith("]") and "[" in r["source"]
        r["other"] = not r["system"] and (r["fstype"] in _OTHER_FS or (mp + "/").startswith(_OTHER_DIRS))
        device = entries.get(mp)
        # Several disks (btrfs, bcachefs) show as any one of them
        if device and not r["bind"] and r["fstype"] not in ("btrfs", "bcachefs", "zfs"):
            want, got = _resolve(device), _resolve(r["source"])
            if want and got and want != got:
                r["drift"] = f"Mounted from {r['source']}, but its fstab entry says {device}"
    loose = [r for r in rows if not (r["system"] or r["other"] or r["owner"])]
    units = _mount_units([r["mountpoint"] for r in loose])
    for r in loose:
        r["origin"] = _origin(r, units.get(r["mountpoint"], {}), fstab_lines)


def _mounted_targets() -> set:
    r = _run("findmnt", "-J", "-l", "-o", "TARGET")
    try:
        return {os.path.normpath(e["target"]) for e in json.loads(r["stdout"]).get("filesystems", []) if e.get("target")}
    except ValueError:
        return set()


def _unit_where(path) -> str:
    try:
        with open(path) as f:
            m = re.search(r"^\s*Where\s*=\s*(\S.*?)\s*$", f.read(), re.M)
    except OSError:
        return ""
    return os.path.normpath(m.group(1)) if m and m.group(1).startswith("/") else ""


def _unmounted_outside() -> list:
    """Mounts set up outside ThothNAS (other /etc/fstab lines, mount unit
    files) that aren't mounted now."""
    mounted, owners, out = _mounted_targets(), svc.mount_owners(), []
    for mp, line in _fstab_outside().items():
        f = line.split()
        if len(f) < 3 or f[2] == "swap" or not mp.startswith("/") or mp in mounted or mp in owners \
                or _is_system_mount(mp):
            continue
        out.append({"mountpoint": mp, "kind": "fstab", "detail": line, "boot": _fstab_boot(line)})
    units = {}
    for path in sorted(glob.glob("/etc/systemd/system/*.mount")):
        where = _unit_where(path)
        if where and where not in mounted and where not in owners and not _is_system_mount(where) \
                and not any(o["mountpoint"] == where for o in out):
            units[os.path.basename(path)] = (where, path)
    props = _unit_props(list(units))
    for name, (where, path) in units.items():
        out.append({"mountpoint": where, "kind": "unit", "detail": path,
                    "boot": props.get(name, {}).get("UnitFileState") == "enabled"})
    return out


def _findmnt() -> list:
    r = _run("findmnt", "-J", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS,SIZE,USED,AVAIL,USE%")
    if not r["ok"]:
        return []
    try:
        return json.loads(r["stdout"]).get("filesystems", [])
    except Exception:
        return []


def _smart_info(device: str) -> dict:
    if not shutil.which("smartctl"):
        # Not a dependency: it comes with a feature (Ubuntu's minimal image has none)
        return {"error": "Reading SMART needs smartmontools, which comes with \"Disk health monitoring\". "
                         "It also warns you when a disk starts to fail.", "feature": "smart"}
    r = _run("smartctl", "-H", "-i", "-A", "-l", "selftest", device, timeout=15)
    # No "ok": smartctl's exit code is a set of flags, set for a device with no
    # SMART (flash chips, many USB bridges) too, and the text says it all.
    # Disk trouble is reported by smartd (Notifications), not by viewing it.
    return {"output": r["stdout"] + "\n" + r["stderr"], "selftest": _selftest_status(device)}


def _selftest_status(device: str) -> dict:
    """The self-test running now, if any, and how long a long one takes:
    smartctl's text puts these far apart, its JSON names them."""
    r = _run("smartctl", "-j", "-c", "-l", "selftest", device, timeout=15)
    try:
        data = json.loads(r["stdout"])
    except ValueError:
        return {}
    out = {}
    ata = (data.get("ata_smart_data") or {})
    status = (ata.get("self_test") or {}).get("status") or {}
    if status.get("remaining_percent") is not None:
        out["running"] = True
        out["remaining"] = status["remaining_percent"]
    minutes = ((ata.get("self_test") or {}).get("polling_minutes") or {}).get("extended")
    nvme = data.get("nvme_self_test_log") or {}
    if nvme.get("current_self_test_operation", {}).get("value"):
        out["running"] = True
        done = nvme.get("current_self_test_completion_percent")
        if done is not None:
            out["remaining"] = 100 - done
    if minutes:
        out["long_minutes"] = minutes
    last = _last_selftest(data)
    if last:
        out["last"] = last
    return out


def _last_selftest(data: dict) -> dict:
    """The newest entry of the disk's self-test log (ATA, NVMe or SCSI), which
    the text report puts at its very end."""
    ata = (((data.get("ata_smart_self_test_log") or {}).get("standard") or {}).get("table") or [])
    if ata:
        t = ata[0]
        return {"type": (t.get("type") or {}).get("string", ""), "result": (t.get("status") or {}).get("string", ""),
                "passed": (t.get("status") or {}).get("passed"), "hours": t.get("lifetime_hours")}
    nvme = (data.get("nvme_self_test_log") or {}).get("table") or []
    if nvme:
        t = nvme[0]
        res = t.get("self_test_result") or {}
        return {"type": (t.get("self_test_code") or {}).get("string", ""), "result": res.get("string", ""),
                "passed": res.get("value") == 0 if "value" in res else None, "hours": t.get("power_on_hours")}
    scsi = data.get("scsi_self_test_0") or {}
    if scsi.get("code"):
        res = scsi.get("result") or {}
        return {"type": scsi["code"].get("string", ""), "result": res.get("string", ""),
                "passed": res.get("value") == 0 if "value" in res else None,
                "hours": (scsi.get("power_on_time") or {}).get("hours")}
    return {}


# --- Routes ---

@filesystems_bp.route("/")
@login_required
def index():
    return render_template("filesystems/index.html", devices=_lsblk())


@filesystems_bp.route("/api/devices")
@login_required
def list_devices():
    return jsonify(_lsblk())


@filesystems_bp.route("/api/mounts")
@login_required
def list_mounts():
    return jsonify(_mounts())


@filesystems_bp.route("/api/mounts/unmounted")
@login_required
def list_unmounted_outside():
    return jsonify(_unmounted_outside())


@filesystems_bp.route("/api/smart/<path:device>")
@login_required
def smart_info(device):
    if not device.startswith("/"):
        device = "/" + device
    if not smart_device(device):
        return jsonify({"error": _("choose a disk")}), 400
    return jsonify(_smart_info(device))


SMART_TESTS = {"short": "short", "long": "long", "stop": None}


@filesystems_bp.route("/api/smart/test", methods=["POST"])
@login_required
def smart_test():
    """Start a self-test by hand, besides smartd's schedule, or stop one. The
    disk runs it itself while staying in use; the result lands in its log."""
    d = request.json or {}
    device, kind = d.get("device") or "", d.get("kind")
    if kind not in SMART_TESTS:
        return jsonify({"error": _("choose a short or long test")}), 400
    if not smart_device(device):
        return jsonify({"error": _("choose a disk")}), 400
    if not shutil.which("smartctl"):
        return jsonify({"error": _("Install Disk health monitoring first")}), 400
    args = ["-X"] if kind == "stop" else ["-t", SMART_TESTS[kind]]
    r = _run("smartctl", *args, device, timeout=30)
    # Bits 0-2 of the exit code mean the command didn't reach the disk or it refused
    if r["rc"] & 7:
        return jsonify({"error": (r["stdout"] + "\n" + r["stderr"]).strip()
                        or _("The disk refused the test")}), 500
    return jsonify({"ok": True, "output": r["stdout"]})


def smart_device(path) -> bool:
    """Whether path is a disk smartctl may be pointed at: a block device in
    /dev, or an NVMe or SCSI generic controller (character devices), never
    any other file root can open (someone with a role can view this)."""
    real = os.path.realpath(path)
    try:
        mode = os.stat(real).st_mode
    except OSError:
        return False
    if not real.startswith("/dev/"):
        return False
    return stat.S_ISBLK(mode) or (stat.S_ISCHR(mode) and bool(re.fullmatch(r"/dev/(nvme\d+|sg\d+)", real)))


def _block_device(path) -> bool:
    """A block device in /dev, never another file a check could be pointed at."""
    real = os.path.realpath(path) if path else ""
    try:
        return real.startswith("/dev/") and stat.S_ISBLK(os.stat(real).st_mode)
    except OSError:
        return False


# --- Format ---

@filesystems_bp.route("/api/format", methods=["POST"])
@login_required
def format_disk():
    d = request.json or {}
    device = d.get("device", "").strip()
    fstype = d.get("fstype", "").strip()
    label = d.get("label", "").strip()
    force = d.get("force", False)

    if not device or not fstype:
        return jsonify({"error": _("device and fstype required")}), 400
    if fstype not in SUPPORTED_FS:
        return jsonify({"error": _("Unsupported filesystem: %(fstype)s", fstype=fstype)}), 400
    if not device.startswith("/dev/"):
        return jsonify({"error": _("device must start with /dev/")}), 400
    # mkfs labels: ext4 takes up to 16 characters, xfs 12
    if not re.fullmatch(r"[A-Za-z0-9_.-]{0,16}", label) or label.startswith("-"):
        return jsonify({"error": _("Label: letters, digits, _ . - only, up to 16 characters")}), 400
    if fstype == "xfs" and len(label) > 12:
        return jsonify({"error": _("xfs labels are at most 12 characters")}), 400
    err, node = _wipe_refusal(device, d.get("unmount"))
    if not err:
        err, entries = _release(device, node, d.get("unmount"))
    if err:
        return jsonify({"error": err}), 400

    result = run_playbook("filesystems/format_disk.yml", extra_vars={
        "device": device,
        "fstype": fstype,
        "label": label,
        "force": force,
    })
    if result.get("success") and entries:
        result["stdout"] = (result.get("stdout") or "") + "\n" + _forget(entries)
    return jsonify(result)


# lsblk types that can hold a filesystem: disks and partitions, unlocked LUKS
# containers, LVM volumes and RAID arrays (whose type is their level)
FORMATTABLE = ("disk", "part", "loop", "crypt", "lvm", "linear", "mpath",
               "raid0", "raid1", "raid4", "raid5", "raid6", "raid10")


def _wipe_refusal(device: str, unmount=False) -> tuple:
    """(why device can't be formatted or wiped, or "" if it can; its lsblk
    entry). With unmount, mounted filesystems don't count when they're all
    that's in the way: _release unmounts them."""
    if not re.fullmatch(r"/dev/[A-Za-z0-9][A-Za-z0-9/_.:+-]*", device) or "/../" in device + "/":
        return "Invalid device name", {}
    try:
        if not stat.S_ISBLK(os.stat(device).st_mode):
            return _("%(device)s is not a disk or partition", device=device), {}
    except OSError:
        return _("%(device)s not found", device=device), {}
    devices = _lsblk(device)
    if not devices:
        return _("Couldn't read %(device)s", device=device), {}
    if devices[0].get("type") not in FORMATTABLE:
        return _("%(device)s is not a disk, partition or volume", device=device), {}
    return ("" if unmount and devices[0]["mounts"] else devices[0]["busy"]), devices[0]


def _device_entries(node) -> tuple:
    """(ThothNAS's fstab entries, other /etc/fstab lines) for the
    filesystems on node, an lsblk entry, whatever name they give it. Looked
    up before erasing, since its UUIDs and labels go with it."""
    devs, uuids, mps = set(), set(), set(node.get("mounts") or [])

    def walk(d):
        devs.add(os.path.realpath(d.get("path") or f"/dev/{d['name']}"))
        if d.get("uuid"):
            uuids.add(d["uuid"])
        mps.update(m for m in d.get("mountpoints") or [] if m and m != "[SWAP]")
        for c in d.get("children") or []:
            walk(c)

    walk(node)

    def ours(device, mountpoint) -> bool:
        if os.path.normpath(mountpoint) in mps:
            return True
        key, _, value = device.partition("=")
        if key == "UUID":
            return value in uuids
        if key in ("LABEL", "PARTUUID", "PARTLABEL"):
            # labels needn't be unique, so only the one that leads to this device
            link = f"/dev/disk/by-{key.lower()}/{value}"
            return os.path.exists(link) and os.path.realpath(link) in devs
        return device.startswith("/dev/") and os.path.realpath(device) in devs

    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM fs_mounts ORDER BY mountpoint")]
    outside = [line for mp, line in _fstab_outside().items() if ours(_unescape(line.split()[0]), mp)]
    return [r for r in rows if ours(r["device"], r["mountpoint"])], outside


def _release(device, node, unmount) -> tuple:
    """Unmount what's mounted from device when asked to. Returns (error,
    ThothNAS's fstab entries for it, to remove once it's erased)."""
    entries, _seen = _device_entries(node)
    if unmount and node.get("mounts"):
        # deepest first, so a mount inside another comes off before it
        for mp in sorted(node["mounts"], key=lambda m: m.count("/"), reverse=True):
            if _is_system_mount(mp):
                return _("%(mp)s is a system mount", mp=mp), []
            r = _run("umount", mp, timeout=60)
            if not r["ok"]:
                return _("Couldn't unmount %(mp)s: %(stderr)s. Stop what's using it and try again.", mp=mp, stderr=r['stderr']), []
        err, _unused = _wipe_refusal(device)
        if err:
            return err, []
    return "", entries


def _forget(entries) -> str:
    """Remove the fstab entries of an erased device and rewrite /etc/fstab."""
    if not entries:
        return ""
    with get_db() as conn:
        conn.executemany("DELETE FROM fs_mounts WHERE id = ?", [(e["id"],) for e in entries])
    note = _("Removed its fstab entries for %(mounts)s.", mounts=', '.join(e['mountpoint'] for e in entries))
    r = write_fstab()
    if not r.get("success"):
        note += f" Rewriting /etc/fstab failed; Apply on the fstab tab to retry: {(r.get('stderr') or '').strip()}"
    return note


SYS_BLOCK = "/sys/class/block"


def _disk_model(node) -> str:
    """The model of the disk node is, or is a partition of (lsblk gives a
    partition none), to tell the right disk from the wrong one."""
    if node.get("model"):
        return node["model"].strip()
    disk = os.path.dirname(os.path.realpath(os.path.join(SYS_BLOCK, node.get("name") or "-")))
    try:
        with open(os.path.join(disk, "device", "model")) as f:
            return f.read().strip()
    except OSError:
        return ""


def _contents(node) -> list:
    """The filesystems (and RAID, LVM... members) lsblk found on node."""
    found = [{"name": node.get("name"), "fstype": node["fstype"], "label": node.get("label") or ""}] \
        if node.get("fstype") else []
    return found + [c for child in node.get("children") or [] for c in _contents(child)]


@filesystems_bp.route("/api/erase-info")
@login_required
def erase_info():
    """What formatting or wiping device would affect: the disk and what's on it,
    the filesystems to unmount, its fstab entries and what uses folders on it."""
    device = request.args.get("device", "").strip()
    err, node = _wipe_refusal(device, unmount=True)
    if not node:
        return jsonify({"error": err}), 400
    entries, outside = _device_entries(node)
    folders = node["mounts"] + [e["mountpoint"] for e in entries]
    return jsonify({"busy": err, "mounts": node["mounts"], "outside": outside,
                    "size": node.get("size") or "", "model": _disk_model(node), "contents": _contents(node),
                    "fstab": [{"device": e["device"], "mountpoint": e["mountpoint"]} for e in entries],
                    "users": svc.path_users(folders)})


@filesystems_bp.route("/api/path-users")
@login_required
def path_users():
    """What uses folders at or inside path, e.g. before unmounting it."""
    return jsonify(svc.path_users([request.args.get("path", "").strip()]))


@filesystems_bp.route("/api/wipefs", methods=["POST"])
@login_required
def wipefs():
    """Erase the filesystem, RAID and partition table signatures, which makes
    the device look empty; the data itself stays on it."""
    d = request.get_json(silent=True) or {}
    device = str(d.get("device", "")).strip()
    err, node = _wipe_refusal(device, d.get("unmount"))
    if not err:
        err, entries = _release(device, node, d.get("unmount"))
    if err:
        return jsonify({"error": err}), 400
    r = _run("wipefs", "-a", device, timeout=60)
    _run("udevadm", "trigger", "--action=change", "--settle", device, timeout=60)
    if r["ok"] and entries:
        r["stdout"] = "\n".join(filter(None, [r["stdout"], _forget(entries)]))
    return jsonify(r)


def _overwrite(task, device, size, random) -> int:
    """Write zeros or random data over the first size bytes. Done here rather
    than with shred, since Ubuntu's Rust shred refuses block devices."""
    chunk = 4 * 1024 ** 2
    zeros = bytes(chunk)
    done, shown = 0, -1
    try:
        fd = os.open(device, os.O_WRONLY | os.O_EXCL)
    except OSError as e:
        task.write(f"Couldn't open {device}: {e.strerror}\n")
        return 1
    try:
        while done < size:
            if task.cancelled:
                task.write("Stopped.\n")
                return 1
            n = min(chunk, size - done)
            buf = memoryview(os.urandom(n) if random else zeros[:n])
            while buf:
                buf = buf[os.write(fd, buf):]
            done += n
            pct = done * 100 // size
            if pct // 5 != shown // 5:
                shown = pct
                task.write(f"{done / 1024 ** 3:.2f} of {size / 1024 ** 3:.2f} GiB written ({pct}%)\n")
        os.fsync(fd)
    except OSError as e:
        task.write(f"Writing to {device} failed after {done} bytes: {e.strerror}\n")
        return 1
    finally:
        os.close(fd)
    return 0


@filesystems_bp.route("/api/wipe", methods=["POST"])
@login_required
def secure_wipe():
    """Overwrite the whole device, or its first size_gib GiB, with zeros or
    random data, as a background task (a whole disk takes hours)."""
    d = request.get_json(silent=True) or {}
    device = str(d.get("device", "")).strip()
    pattern = d.get("pattern")
    if pattern not in ("zero", "random"):
        return jsonify({"error": _("pattern must be zero or random")}), 400
    err, node = _wipe_refusal(device, d.get("unmount"))
    if err:
        return jsonify({"error": err}), 400
    r = _run("blockdev", "--getsize64", device)
    if not r["ok"]:
        return jsonify({"error": r["stderr"] or f"Couldn't read the size of {device}"}), 400
    total = int(r["stdout"])
    size = None
    if d.get("size_gib") not in (None, ""):
        try:
            size = int(float(d["size_gib"]) * 1024) * 1024 ** 2     # whole MiB
        except (TypeError, ValueError, OverflowError):
            size = 0
        if size <= 0:
            return jsonify({"error": _("Amount to wipe must be a positive number of GiB")}), 400
        if size >= total:
            size = None
    is_disk = node.get("type") == "disk"
    err, entries = _release(device, node, d.get("unmount"))
    if err:
        return jsonify({"error": err}), 400
    def job(task):
        rc = _overwrite(task, device, size or total, pattern == "random")
        if is_disk:
            # drop the partitions the kernel still remembers from the old table
            run_command(task, ["blockdev", "--rereadpt", device])
        run_command(task, ["udevadm", "trigger", "--action=change", "--settle", device])
        if entries:
            # stopped part way, the start of the device (and the filesystem) may still be there
            task.write((_forget(entries) if rc == 0 else
                        "Its fstab entries were kept; remove them on the fstab tab if it's no longer needed.") + "\n")
        return rc

    what = f"first {size / 1024 ** 3:g} GiB of {device}" if size else device
    return task_response(start_task(f"Wipe {what} with {'zeros' if pattern == 'zero' else 'random data'}", job))


# --- Mount / Unmount ---

# Signatures of devices that belong to something else (RAID, LVM, LUKS, a
# pool) and are never mounted themselves
_NOT_MOUNTABLE = {"swap", "LVM2_member", "crypto_LUKS", "bcache", "zfs_member"}


def _by_id_names() -> dict:
    """{kernel device: its preferred /dev/disk/by-id link}."""
    from modules import blockdev
    return blockdev.by_id_names()


def _stable_device(device: str, by_id: dict = None, uuid: str = "") -> str:
    """A name for device that survives a reboot. Only kernel names such as
    /dev/sdb1 or /dev/dm-3 change between boots; links (/dev/mapper/...,
    /dev/disk/...), image files and UUID= are kept as they are. Without a
    by-id link (e.g. a virtual disk with no serial) the filesystem UUID is
    used."""
    if not device.startswith("/dev/") or os.path.islink(device) or not os.path.exists(device) \
            or not stat.S_ISBLK(os.stat(device).st_mode):
        return device
    link = (by_id if by_id is not None else _by_id_names()).get(device)
    if link:
        return link
    if not uuid:
        r = _run("blkid", "-s", "UUID", "-o", "value", device)
        uuid = r["stdout"] if r["ok"] else ""
    return f"UUID={uuid}" if uuid else device


@filesystems_bp.route("/api/mountable")
@login_required
def list_mountable():
    """Devices holding a filesystem, for the mount dialog's device finder."""
    from modules import blockdev
    by_id, out, seen, shared = _by_id_names(), [], set(), blockdev.exported()

    def walk(devices, disk):
        for d in devices:
            top = disk or d
            fs = d.get("fstype") or ""
            path = d.get("path") or f"/dev/{d['name']}"
            # A RAID or LVM device is listed under each of its disks; zram is
            # memory; a filesystem on a disk shared over the network is the client's
            if fs and fs not in _NOT_MOUNTABLE and not fs.endswith("_member") and path not in seen \
                    and not path.startswith("/dev/zram") and os.path.basename(os.path.realpath(path)) not in shared:
                seen.add(path)
                out.append({"path": path, "stable": _stable_device(path, by_id, d.get("uuid") or ""), "size": d.get("size") or "",
                            "fstype": fs, "label": d.get("label") or "", "type": d.get("type") or "",
                            "disk": (top.get("model") or "").strip(),
                            "mountpoints": [m for m in d.get("mountpoints") or [] if m]})
            walk(d.get("children") or [], top)

    walk(_lsblk(), None)
    return jsonify(out)


@filesystems_bp.route("/api/suggest-mountpoint")
@login_required
def suggest_mountpoint():
    """A free folder under /mnt for device: named after its label, LVM or
    RAID name, else its UUID (a kernel name like sdb1 can belong to another
    disk after a reboot), an image file's name, or a share's last folder."""
    device = request.args.get("device", "").strip()
    key, _, value = device.partition("=")
    if key in ("LABEL", "PARTLABEL"):
        name = value
    elif key in ("UUID", "PARTUUID"):
        name = "disk-" + value[:8]
    elif device.startswith("/dev/"):
        d = (_lsblk(device) or [{}])[0]
        # LVM and RAID names are chosen by the owner and don't change
        named = device.startswith(("/dev/mapper/", "/dev/md/"))
        name = d.get("label") or (os.path.basename(device) if named else "") \
            or (f"disk-{d['uuid'][:8]}" if d.get("uuid") else os.path.basename(os.path.realpath(device)))
    elif device.startswith("/"):
        name = os.path.splitext(os.path.basename(device))[0]
    else:  # host:/path or //host/share
        name = device.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    name = re.sub(r"[^\w.-]+", "_", name).strip("._") or "data"

    with get_db() as conn:
        taken = {r["mountpoint"] for r in conn.execute("SELECT mountpoint FROM fs_mounts")}
    taken |= set(_fstab_outside())
    for i in range(1, 100):
        mp = f"/mnt/{name}" + (f"-{i}" if i > 1 else "")
        # An empty folder is fine to mount over; anything else is in use
        if mp not in taken and not os.path.ismount(mp) and (not os.path.lexists(mp) or (
                os.path.isdir(mp) and not os.path.islink(mp) and not os.listdir(mp))):
            return jsonify({"mountpoint": mp})
    return jsonify({"mountpoint": ""})

@filesystems_bp.route("/api/mount", methods=["POST"])
@login_required
def mount_device():
    """Mount now; with boot (the default), also add an fstab entry for it and
    write /etc/fstab, so it's mounted again after a restart."""
    d = request.get_json(silent=True) or {}
    try:
        e = _clean_entry({**d, "fstype": d.get("fstype") or "auto", "options": d.get("options") or "defaults"})
    except ValueError as err:
        return jsonify({"ok": False, "error": str(err)}), 400
    with _mount_lock:
        return _mount(d, e)


def _device_node(spec) -> str:
    """The /dev path an fstab device (UUID=..., LABEL=..., a path) names."""
    key, _sep, value = spec.partition("=")
    if key in ("UUID", "LABEL", "PARTUUID", "PARTLABEL") and value:
        return f"/dev/disk/by-{key.lower()}/{value}"
    return spec


def _mount(d, e):
    if os.path.normpath(e["mountpoint"]) in _mounted_targets():
        return jsonify({"ok": False, "error": f"Something is already mounted at {e['mountpoint']}."}), 409
    from modules import blockdev
    # The client's filesystem on a disk shared over iSCSI or NVMe: mounting it
    # here as well, while the client writes it, corrupts it
    shared = blockdev.exported_by(_device_node(e["device"]))
    if shared:
        return jsonify({"ok": False, "error": shared}), 409
    os.makedirs(e["mountpoint"], exist_ok=True)
    cmd = ["mount"]
    if e["fstype"] != "auto":
        cmd += ["-t", e["fstype"]]
    if e["options"] != "defaults":
        cmd += ["-o", e["options"]]
    cmd += [e["device"], e["mountpoint"]]

    r = _run(*cmd, timeout=30)
    renamed = f"{d.get('device', '').strip()} was saved as {e['device']}, which stays the same after a reboot." \
        if e["device"] != d.get("device", "").strip() else ""
    if r["ok"] and d.get("boot", True):
        # A missing disk must not stop the machine from booting
        opts = e["options"].split(",")
        if "nofail" not in opts and e["fstype"] not in ("nfs", "nfs4", "cifs"):
            e["options"] = ",".join([o for o in opts if o != "defaults"] + ["nofail"]) if opts != ["defaults"] else "defaults,nofail"
        # A disk on iSCSI (Storage › iSCSI Disks) is there only once the network is
        if "_netdev" not in e["options"].split(",") and _on_network(e["device"]):
            e["options"] += ",_netdev"
        _upsert_mount(e)
        w = write_fstab()
        saved = "Added to /etc/fstab, so it's mounted at boot." if w.get("success") else \
            f"Writing /etc/fstab failed; Apply on the fstab tab to retry: {(w.get('stderr') or '').strip()}"
        r["note"] = " ".join(filter(None, [saved, renamed]))
    elif r["ok"]:
        svc.note_mount("Filesystems", "/filesystems/", e["mountpoint"])
    return jsonify(r)


@filesystems_bp.route("/api/unmount", methods=["POST"])
@login_required
def unmount_device():
    d = request.json or {}
    target = d.get("target", "").strip()  # mountpoint or device
    if not target:
        return jsonify({"error": _("target required")}), 400
    if _is_system_mount(target):
        return jsonify({"error": _("%(target)s is a system mount and can't be unmounted here", target=target)}), 400
    lazy = d.get("lazy", False)
    cmd = ["umount"] + (["-l"] if lazy else []) + [target]
    r = _run(*cmd, timeout=30)
    if r["ok"] and target.startswith("/"):
        svc.note_mount("Filesystems", "/filesystems/", target, on=False)
    return jsonify(r)


# --- Filesystem Check / Repair ---

@filesystems_bp.route("/api/check", methods=["POST"])
@login_required
def check_fs():
    d = request.json or {}
    device = str(d.get("device", "")).strip()
    if not _block_device(device):
        return jsonify({"error": _("choose a disk or partition")}), 400
    # What's on it now, not what the page showed (blank right after a format,
    # before udev has looked)
    info = next(iter(_lsblk(device)), {})
    fstype = info.get("fstype") or str(d.get("fstype", "")).strip()

    if fstype in ("ext2", "ext3", "ext4"):
        r = _run("e2fsck", "-n", device, timeout=120)
    elif fstype == "xfs":
        r = _run("xfs_repair", "-n", device, timeout=120)
    elif fstype == "btrfs":
        r = _run("btrfs", "check", "--readonly", device, timeout=120)
    elif fstype == "bcachefs":
        # An empty pipe, not /dev/null, or an encrypted one waits for its
        # passphrase (see modules/bcachefs.py)
        r = _run("bcachefs", "fsck", device, timeout=120, input="")
    elif fstype == "zfs_member":
        # A pool is checked as a whole (a scrub, on Storage › ZFS): show its
        # state and errors, which is what a check of one disk can tell
        pool = info.get("label") or ""
        if not shutil.which("zpool"):
            return jsonify({"error": "This disk is part of a ZFS pool. Install ZFS on the Features page "
                                     "to check it."}), 400
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", pool):
            return jsonify({"error": _("This disk is part of a ZFS pool with no name ThothNAS can read.")}), 400
        r = _run("zpool", "status", "-v", pool, timeout=30)
        if not r["ok"]:
            r["stderr"] += f"\n\nIf {pool} isn't imported, import it on Storage › ZFS to check it."
        if r["ok"]:
            r["stdout"] += f"\n\nTo check every block of {pool}, run a scrub on Storage › ZFS."
    else:
        hint = {"linux_raid_member": N_("Check the array it belongs to on Storage › RAID."),
                "crypto_LUKS": N_("Unlock it and check the filesystem inside."),
                "LVM2_member": N_("Check the logical volumes on it instead.")}.get(fstype, "")
        what = _("a %(fstype)s device", fstype=fstype) if fstype else _("a device with no filesystem")
        return jsonify({"error": _("There is no check for %(what)s.", what=what) + (" " + _(hint) if hint else "")}), 400
    return jsonify(r)


@filesystems_bp.route("/api/resize", methods=["POST"])
@login_required
def resize_fs():
    d = request.json or {}
    device = d.get("device", "").strip()
    fstype = d.get("fstype", "").strip()
    if not device:
        return jsonify({"error": _("device required")}), 400

    if fstype == "xfs":
        # XFS can only grow, needs to be mounted
        mountpoint = d.get("mountpoint", "").strip()
        if not mountpoint:
            return jsonify({"error": _("mountpoint required for xfs resize")}), 400
        r = _run("xfs_growfs", mountpoint, timeout=60)
    elif fstype == "btrfs":
        mountpoint = d.get("mountpoint", "").strip()
        size = d.get("size", "max")
        r = _run("btrfs", "filesystem", "resize", size, mountpoint, timeout=60)
    elif fstype == "zfs":
        r = _run("zpool", "online", "-e", d.get("pool", ""), device, timeout=30)
    elif fstype == "bcachefs":
        # Onto the new space of every member whose disk has grown, as the
        # Bcachefs page's Grow does
        from modules import bcachefs
        fs = bcachefs._mount_for(os.path.realpath(d.get("mountpoint", "").strip() or "/nonexistent"))
        if not fs:
            return jsonify({"error": _("mount the bcachefs filesystem first, and give its mount point")}), 400
        out = []
        rc = bcachefs.grow(fs, out.append)
        r = {"ok": rc == 0, "stdout": "".join(out).strip(), "stderr": "", "rc": rc}
    else:
        # ext4
        r = _run("resize2fs", device, timeout=120)
    return jsonify(r)


# --- ext2/3/4 settings (tune2fs) ---
# They live in the filesystem's own superblock, so they move with the disk
# and need no restore step.

EXT_TYPES = ("ext2", "ext3", "ext4")
EXT_ERRORS = ("continue", "remount-ro", "panic")


def _ext_device(device):
    """The device if it holds an ext filesystem, or raises ValueError."""
    if not _block_device(device):
        raise ValueError(_("choose a disk or partition"))
    fstype = _run("blkid", "-o", "value", "-s", "TYPE", device)["stdout"]
    if fstype not in EXT_TYPES:
        raise ValueError(_("%(device)s doesn't hold an ext2, ext3 or ext4 filesystem", device=device))
    return device


def _ext_settings(device) -> dict:
    r = _run("tune2fs", "-l", device)
    if not r["ok"]:
        raise ValueError(r["stderr"] or _("tune2fs can't read %(device)s", device=device))
    info = {k.strip(): v.strip() for k, v in
            (l.split(":", 1) for l in r["stdout"].splitlines() if ":" in l)}

    def num(key):
        try:
            return int(info.get(key, "").split()[0])
        except (IndexError, ValueError):
            return 0
    blocks, reserved, bsize = num("Block count"), num("Reserved block count"), num("Block size")
    label = info.get("Filesystem volume name", "")
    return {"device": device, "label": "" if label == "<none>" else label,
            "reserved_pct": round(reserved * 100 / blocks, 2) if blocks else 0,
            "reserved_bytes": reserved * bsize, "size": blocks * bsize,
            # tune2fs shows -1 for "never" (0 before e2fsprogs 1.42)
            "max_mounts": max(num("Maximum mount count"), 0), "mounts": num("Mount count"),
            "interval_days": num("Check interval") // 86400,
            # tune2fs -l words it as "Remount read-only", tune2fs -e takes remount-ro
            "errors": {"remount read-only": "remount-ro"}.get(info.get("Errors behavior", "").lower(),
                                                              info.get("Errors behavior", "").lower()),
            "last_checked": info.get("Last checked", "")}


@filesystems_bp.route("/api/ext")
@login_required
def ext_settings():
    try:
        return jsonify(_ext_settings(_ext_device(str(request.args.get("device", "")).strip())))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@filesystems_bp.route("/api/ext", methods=["POST"])
@login_required
def ext_save():
    """Space kept for root (5% by default: on a big data disk that's a lot of
    space no share can use), the label, the periodic check and what happens on
    an error. All can change while the filesystem is mounted."""
    d = request.json or {}
    try:
        device = _ext_device(str(d.get("device", "")).strip())
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    try:
        pct = float(d.get("reserved_pct"))
        mounts, days = int(d.get("max_mounts") or 0), int(d.get("interval_days") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": _("the space kept for root, mounts and days are numbers")}), 400
    label, errors = str(d.get("label", "")).strip(), str(d.get("errors", "")).strip()
    if not 0 <= pct <= 50:
        return jsonify({"error": _("the space kept for root is 0 to 50 percent")}), 400
    if not 0 <= mounts <= 16000 or not 0 <= days <= 3650:
        return jsonify({"error": _("check every 0 to 16000 mounts and 0 to 3650 days (0 is never)")}), 400
    if not re.fullmatch(r"[A-Za-z0-9_.-]{0,16}", label) or label.startswith("-"):
        return jsonify({"error": _("label: up to 16 letters, numbers, dots, dashes and underscores")}), 400
    if errors not in EXT_ERRORS:
        return jsonify({"error": _("choose what happens on an error")}), 400
    r = _run("tune2fs", "-m", f"{pct:g}", "-c", str(mounts or -1), "-i", f"{days}d", "-e", errors, device,
             timeout=60)
    # Its own call: on a mounted filesystem tune2fs sets a label through the
    # kernel (FS_IOC_SETFSLABEL) and then stops, skipping any other option
    if r["ok"] and label != _ext_settings(device)["label"]:
        r = _run("tune2fs", "-L", label, device, timeout=60)
    if not r["ok"]:
        return jsonify({"error": r["stderr"] or r["stdout"] or _("tune2fs failed")}), 500
    return jsonify(_ext_settings(device))


# --- fstab Management ---
# ThothNAS owns only the marked block below in /etc/fstab (written with
# Ansible's blockinfile); every other line is left as it is.

FSTAB = "/etc/fstab"
FSTAB_BEGIN = "# BEGIN ThothNAS managed mounts (Filesystems > fstab)"
FSTAB_END = "# END ThothNAS managed mounts (Filesystems > fstab)"
# A device, or any absolute path: mount sets up a loop device for an image file
_DEVICE_RE = re.compile(r"^(/.+|(UUID|PARTUUID|LABEL|PARTLABEL)=\S+|[\w.-]+:/\S*|//[\w.-]+/\S+|[\w.-]+)$")
_TOKEN_RE = re.compile(r"^[\w.+-]+$")
_OPTIONS_RE = re.compile(r"^[\w.,=:/@+-]+$")


def _escape(field):
    """fstab fields can't hold spaces or tabs; they are written octal."""
    return field.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011")


def _unescape(field):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _clean_entry(d) -> dict:
    """A validated fs_mounts row, or ValueError."""
    e = {k: str(d.get(k) or "").strip() for k in ("device", "mountpoint", "fstype", "options")}
    e["options"] = e["options"] or "defaults"
    e["fstype"] = e["fstype"] or "auto"
    e["enabled"] = 1 if d.get("enabled", True) else 0
    if any(c in v for v in e.values() if isinstance(v, str) for c in "\n\r\0"):
        raise ValueError(_("fields must be on one line"))
    if not e["device"] or not _DEVICE_RE.match(e["device"]):
        raise ValueError(_("device: /dev/..., UUID=..., LABEL=..., an image file, host:/path or //host/share"))
    if d.get("stable"):
        e["device"] = _stable_device(e["device"])
    mp = e["mountpoint"]
    if not mp.startswith("/") or os.path.normpath(mp) != mp.rstrip("/") or "\t" in mp:
        raise ValueError(_("the mount point must be an absolute path"))
    e["mountpoint"] = mp = os.path.normpath(mp)
    if mp in SYSTEM_MOUNTS or mp == "/" or any(mp == p or mp.startswith(p + "/") for p in ("/proc", "/sys", "/dev", "/run")):
        raise ValueError(_("%(mp)s is a system location", mp=mp))
    if not _TOKEN_RE.match(e["fstype"]):
        raise ValueError(_("the filesystem type is a single word, e.g. ext4"))
    if not _OPTIONS_RE.match(e["options"]):
        raise ValueError(_("options: comma-separated, without spaces, e.g. defaults,nofail"))
    for k in ("dump", "passno"):
        try:
            e[k] = int(d.get(k) or 0)
        except (TypeError, ValueError):
            raise ValueError(_("%(k)s is a number", k=k))
        if not 0 <= e[k] <= 2:
            raise ValueError(_("%(k)s is 0, 1 or 2", k=k))
    return e


def _fstab_outside() -> dict:
    """{mount point: line} of /etc/fstab lines outside ThothNAS's block."""
    out, inside = {}, False
    try:
        with open(FSTAB) as f:
            for line in f:
                s = line.strip()
                if s == FSTAB_BEGIN:
                    inside = True
                elif s == FSTAB_END:
                    inside = False
                elif not inside and s and not s.startswith("#"):
                    fields = s.split()
                    if len(fields) >= 2:
                        out[os.path.normpath(_unescape(fields[1]))] = s
    except OSError:
        pass
    return out


def _upsert_mount(e) -> int:
    """Insert, or update the entry for the same mount point. Returns its id."""
    with get_db() as conn:
        row = conn.execute("SELECT id FROM fs_mounts WHERE mountpoint = ? ORDER BY id LIMIT 1", (e["mountpoint"],)).fetchone()
        cols = ("device", "mountpoint", "fstype", "options", "dump", "passno", "enabled")
        if row:
            conn.execute(f"UPDATE fs_mounts SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                         [e[c] for c in cols] + [row["id"]])
            # Duplicates left by older versions
            conn.execute("DELETE FROM fs_mounts WHERE mountpoint = ? AND id != ?", (e["mountpoint"], row["id"]))
            return row["id"]
        return conn.execute(f"INSERT INTO fs_mounts ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})",
                            [e[c] for c in cols]).lastrowid


@filesystems_bp.route("/api/fstab/entries")
@login_required
def list_fstab_entries():
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM fs_mounts ORDER BY mountpoint")]
    outside = _fstab_outside()
    for r in rows:
        r["conflict"] = outside.get(os.path.normpath(r["mountpoint"]), "")
    return jsonify(rows)


@filesystems_bp.route("/api/fstab/entries", methods=["POST"])
@login_required
def add_fstab_entry():
    try:
        e = _clean_entry(request.get_json(silent=True) or {})
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM fs_mounts WHERE mountpoint = ?", (e["mountpoint"],)).fetchone():
            return jsonify({"error": _("there is already an entry for %(mountpoint)s", mountpoint=e['mountpoint'])}), 400
    _upsert_mount(e)
    return jsonify({"ok": True})


@filesystems_bp.route("/api/fstab/entries/<int:entry_id>", methods=["PUT"])
@login_required
def update_fstab_entry(entry_id):
    try:
        e = _clean_entry(request.get_json(silent=True) or {})
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM fs_mounts WHERE mountpoint = ? AND id != ?", (e["mountpoint"], entry_id)).fetchone():
            return jsonify({"error": _("there is already an entry for %(mountpoint)s", mountpoint=e['mountpoint'])}), 400
        cols = ("device", "mountpoint", "fstype", "options", "dump", "passno", "enabled")
        conn.execute(f"UPDATE fs_mounts SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                     [e[c] for c in cols] + [entry_id])
    return jsonify({"ok": True})


@filesystems_bp.route("/api/fstab/entries/<int:entry_id>", methods=["DELETE"])
@login_required
def delete_fstab_entry(entry_id):
    with get_db() as conn:
        conn.execute("DELETE FROM fs_mounts WHERE id = ?", (entry_id,))
    return jsonify({"ok": True})


@filesystems_bp.route("/api/fstab/apply", methods=["POST"])
@login_required
def apply_fstab():
    return jsonify(write_fstab())


def write_fstab() -> dict:
    """Write the enabled entries into ThothNAS's block of /etc/fstab and
    mount them. A mount point that already has a line elsewhere in
    /etc/fstab is refused rather than listed twice."""
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM fs_mounts WHERE enabled = 1 ORDER BY mountpoint")]
    entries, errors = [], []
    outside = _fstab_outside()
    for r in rows:
        try:
            e = _clean_entry(r)
        except ValueError as err:
            errors.append(f"{r['mountpoint']}: {err}")
            continue
        if e["mountpoint"] in outside:
            errors.append(f"{e['mountpoint']} is already in /etc/fstab outside ThothNAS's entries: {outside[e['mountpoint']]}")
            continue
        entries.append({"device": _escape(e["device"]), "mountpoint": _escape(e["mountpoint"]), "path": e["mountpoint"],
                        "fstype": e["fstype"], "options": e["options"], "dump": e["dump"], "passno": e["passno"]})
    if len({e["path"] for e in entries}) != len(entries):
        errors.append("two enabled entries use the same mount point")
    if errors:
        return {"success": False, "rc": 1, "stdout": "", "stderr": "Nothing was changed.\n" + "\n".join(errors)}
    return run_playbook("filesystems/apply_fstab.yml", extra_vars={
        "fstab_entries": entries, "fstab_begin": FSTAB_BEGIN, "fstab_end": FSTAB_END})


# --- Moving a mount point ---
# Everything ThothNAS keeps that uses folders on the filesystem moves with it
# (svc.move_paths). While services still use the old place, the filesystem
# is bind-mounted at the new one, so it is never missing from either; the old
# mount goes once the sections have been rewritten. A symlink can be left at
# the old place for anything set up outside ThothNAS.

MOUNTINFO = "/proc/self/mountinfo"


def _mount_points() -> list:
    try:
        with open(MOUNTINFO) as f:
            return [_unescape(line.split()[4]) for line in f if len(line.split()) > 4]
    except OSError:
        return []


def _move_check(entry_id, new):
    """(entry, new mount point, error) for moving entry_id's mount point to new."""
    with get_db() as conn:
        row = conn.execute("SELECT * FROM fs_mounts WHERE id = ?", (entry_id,)).fetchone()
    if not row:
        return None, "", "no such fstab entry"
    row = dict(row)
    try:
        new = _clean_entry({**row, "mountpoint": str(new or "").strip()})["mountpoint"]
    except ValueError as e:
        return row, "", str(e)
    old = os.path.normpath(row["mountpoint"])
    if new == old:
        return row, new, "that is already its mount point"
    if svc.inside(new, old) or svc.inside(old, new):
        return row, new, "the new mount point can't be inside the old one, nor hold it"
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM fs_mounts WHERE mountpoint = ? AND id != ?", (new, entry_id)).fetchone():
            return row, new, f"there is already an entry for {new}"
    if new in _fstab_outside():
        return row, new, f"{new} is already in /etc/fstab outside ThothNAS's entries"
    points = _mount_points()
    if new in points:
        return row, new, f"something is already mounted at {new}"
    if os.path.lexists(new) and (os.path.islink(new) or not os.path.isdir(new)):
        return row, new, f"{new} exists and isn't a folder"
    if os.path.isdir(new) and os.listdir(new):
        return row, new, f"{new} isn't empty; choose an empty or new folder"
    nested = [p for p in points if p != old and svc.inside(p, old)]
    if nested:
        return row, new, f"unmount what is mounted inside {old} first: {', '.join(nested)}"
    return row, new, ""


@filesystems_bp.route("/api/fstab/entries/<int:entry_id>/move")
@login_required
def move_plan(entry_id):
    """What moving the entry's mount point would change, without changing it."""
    row, new, err = _move_check(entry_id, request.args.get("mountpoint", ""))
    if not row:
        return jsonify({"error": err}), 404
    if err:
        return jsonify({"error": err}), 400
    old = os.path.normpath(row["mountpoint"])
    return jsonify({"old": old, "new": new, "mounted": old in _mount_points(), **svc.path_moves(old, new)})


@filesystems_bp.route("/api/fstab/entries/<int:entry_id>/move", methods=["POST"])
@login_required
def move_mountpoint(entry_id):
    d = request.get_json(silent=True) or {}
    row, new, err = _move_check(entry_id, d.get("mountpoint", ""))
    if not row:
        return jsonify({"error": err}), 404
    if err:
        return jsonify({"error": err}), 400
    symlink = bool(d.get("symlink"))
    return task_response(start_task(f"Move {row['mountpoint']} to {new}",
                                    lambda task: _move(task, row, new, symlink)))


def _move(task, row, new, symlink) -> int:
    old = os.path.normpath(row["mountpoint"])
    w = task.write
    # Checked again: things may have changed since the request
    _, _, err = _move_check(row["id"], new)
    if err:
        w(f"Nothing was changed: {err}\n")
        return 1
    plan = svc.path_moves(old, new)
    was_mounted = old in _mount_points()
    made = not os.path.exists(new)
    bound = False

    def undo(why):
        w(f"{why}\nPutting everything back...\n")
        with get_db() as conn:
            conn.execute("UPDATE fs_mounts SET mountpoint = ? WHERE id = ?", (old, row["id"]))
        r = write_fstab()
        if not r.get("success"):
            w(f"Rewriting /etc/fstab failed; Apply on the fstab tab to retry: {(r.get('stderr') or '').strip()}\n")
        if bound:
            _run("umount", new)
        if made:
            try:
                os.rmdir(new)
            except OSError:
                pass
        w("Nothing was changed.\n")
        return 1

    if was_mounted:
        os.makedirs(new, exist_ok=True)
        r = _run("mount", "--bind", old, new)
        if not r["ok"]:
            if made:
                os.rmdir(new)
            w(f"Couldn't mount {old} at {new} as well: {r['stderr']}\nNothing was changed.\n")
            return 1
        bound = True
        w(f"{old} is also at {new} for now.\n")

    with get_db() as conn:
        conn.execute("UPDATE fs_mounts SET mountpoint = ? WHERE id = ?", (new, row["id"]))
    if row["enabled"]:
        r = write_fstab()
        if not r.get("success") and not _in_block(new):
            return undo(f"Writing /etc/fstab failed: {(r.get('stderr') or r.get('stdout') or '').strip()}")
        if not r.get("success"):
            w(f"/etc/fstab is written, but applying it reported: {(r.get('stderr') or '').strip()}\n")
        else:
            w(f"/etc/fstab now mounts {row['device']} at {new}.\n")

    try:
        moved = svc.move_paths(old, new)
    except Exception as e:  # e.g. a path that must be unique is taken at the new place
        logger.exception("Moving the paths in %s failed", old)
        return undo(f"Updating what uses {old} failed: {e}")
    for m in moved["moved"]:
        w(f"  {m['section']}: {m['what']}: {m['path']} → {m['new']}\n")
    n = len(moved["moved"])
    w(f"Updated {n} {'path' if n == 1 else 'paths'}.\n" if n else f"Nothing in ThothNAS used {old}.\n")

    rc = svc.apply_moved(moved["apply"], old, new, w)
    from scheduler import sync_cron
    sync_cron()

    still = False
    if was_mounted:
        r = _run("umount", old)
        if r["ok"]:
            w(f"\nUnmounted {old}.\n")
        else:
            still = True
            w(f"\n{old} is still mounted as well ({r['stderr']}): something outside ThothNAS uses it. "
              f"Unmount it on the Mounts tab once that has stopped; it isn't mounted there after a restart.\n")
    if symlink:
        rc = _old_symlink(old, new, still, w) or rc

    if plan["manual"]:
        w("\nCheck these by hand, they still use the old place:\n")
        w("".join(f"  {m['section']}: {m['what']} ({m['path']}): {m['why']}\n" for m in plan["manual"]))
    lost = [a for a in plan["above"] if not a["still"]]
    if lost:
        w(f"\nThese use a folder holding {old}, which no longer holds it:\n")
        w("".join(f"  {a['section']}: {a['what']} ({a['path']})\n" for a in lost))
    return rc


def _old_symlink(old, new, still, w) -> int:
    """Leave a symlink at old pointing at new, for what still uses old."""
    if still or old in _mount_points():
        w(f"No symlink at {old}: it is still mounted.\n")
        return 1
    if os.path.islink(old):
        if os.readlink(old) == new:
            return 0
        w(f"No symlink at {old}: there is one already, to {os.readlink(old)}.\n")
        return 1
    try:
        if os.path.isdir(old):
            os.rmdir(old)  # only ever an empty folder
        elif os.path.lexists(old):
            raise OSError(f"{old} is a file")
        os.symlink(new, old)
    except OSError as e:
        w(f"No symlink at {old}: {e.strerror or e}.\n")
        return 1
    w(f"{old} is now a symlink to {new}.\n")
    return 0

@filesystems_bp.route("/api/mounts/adopt", methods=["POST"])
@login_required
def adopt_mount():
    """Take over a mount set up outside ThothNAS as an entry on the fstab tab.
    A line elsewhere in /etc/fstab moves into ThothNAS's block (the original
    stays as a comment) and the fstab tab is applied; a mount made by hand
    gets an entry, to Apply there."""
    mp = str((request.get_json(silent=True) or {}).get("mountpoint", "")).strip()
    if not mp.startswith("/"):
        return jsonify({"error": _("mountpoint required")}), 400
    mp = os.path.normpath(mp)
    owner = svc.mount_owners().get(mp)
    if owner:
        return jsonify({"error": _("%(mp)s is already managed on the %(section)s page", mp=mp, section=owner['section'])}), 400
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM fs_mounts WHERE mountpoint = ?", (mp,)).fetchone():
            return jsonify({"error": _("the fstab tab already has an entry for %(mp)s", mp=mp)}), 400
    line = _fstab_outside().get(mp)
    if line:
        return _adopt_fstab_line(mp, line)
    m = next((r for r in _mounts() if os.path.normpath(r["mountpoint"]) == mp), None)
    if not m or not m["origin"]:
        return jsonify({"error": _("%(mp)s isn't a mount set up outside ThothNAS", mp=mp)}), 400
    if m["origin"]["kind"] in ("unit", "generator"):
        return jsonify({"error": _("%(mp)s is mounted by %(detail)s; change it there", mp=mp, detail=m['origin']['detail'])}), 400
    if m["bind"]:
        return jsonify({"error": _("%(mp)s is a bind mount, which can't be taken over; add it on the fstab tab", mp=mp)}), 400
    # host:/path (NFS) and //host/share (SMB) are network shares
    if not m["source"].startswith("/") or m["source"].startswith("//"):
        return jsonify({"error": _("%(mp)s is mounted from %(source)s; set network shares up on the Remote mounts page", mp=mp, source=m['source'])}), 400
    ro = "ro" in m["options"].split(",")
    try:
        e = _clean_entry({"device": m["source"], "stable": True, "mountpoint": mp, "fstype": m["fstype"],
                          "options": "defaults,nofail" + (",ro" if ro else "")})
    except ValueError as err:
        return jsonify({"error": _("it can't be taken over: %(err)s", err=err)}), 400
    _upsert_mount(e)
    return jsonify({"ok": True, "note": _("Added %(device)s on %(mp)s to the fstab tab; Apply there to mount it at boot.", device=e['device'], mp=mp)})


def _on_network(device) -> bool:
    """Whether device (a path, or UUID=... as fstab has it) is (a partition
    of) a disk reached over iSCSI."""
    if not device.startswith("/"):
        found = _run("findfs", device, timeout=10)
        if not found["ok"]:
            return False
        device = found["stdout"]
    r = _run("lsblk", "-nso", "TRAN", device, timeout=10)
    return r["ok"] and "iscsi" in r.get("stdout", "").split()


def _in_block(mp) -> bool:
    """Whether ThothNAS's block of /etc/fstab has a line for mp."""
    inside = False
    with open(FSTAB) as f:
        for line in f:
            s = line.strip()
            if s in (FSTAB_BEGIN, FSTAB_END):
                inside = s == FSTAB_BEGIN
            elif inside and len(s.split()) > 1 and os.path.normpath(_unescape(s.split()[1])) == mp:
                return True
    return False


def _adopt_fstab_line(mp, line):
    f = line.split()
    try:
        e = _clean_entry({"device": _unescape(f[0]), "mountpoint": mp, "fstype": f[2] if len(f) > 2 else "",
                          "options": f[3] if len(f) > 3 else "", "dump": f[4] if len(f) > 4 else 0,
                          "passno": f[5] if len(f) > 5 else 0})
    except ValueError as err:
        return jsonify({"error": _("this line can't be taken over (%(err)s), so it stays in /etc/fstab: %(line)s", err=err, line=line)}), 400
    with open(FSTAB) as fh:
        original = fh.read()
    lines, inside, done = original.splitlines(keepends=True), False, False
    for i, l in enumerate(lines):
        s = l.strip()
        if s in (FSTAB_BEGIN, FSTAB_END):
            inside = s == FSTAB_BEGIN
        elif not inside and not done and s == line:
            lines[i], done = f"{FSTAB_ADOPTED} {l.lstrip()}", True
    if not done:
        return jsonify({"error": _("/etc/fstab changed meanwhile; reload and try again")}), 409

    def put(text):
        with open(FSTAB + ".tmp", "w") as fh:
            fh.write(text)
        shutil.copymode(FSTAB, FSTAB + ".tmp")
        os.replace(FSTAB + ".tmp", FSTAB)

    put("".join(lines))
    entry_id = _upsert_mount(e)
    r = write_fstab()
    if r.get("success"):
        return jsonify({"ok": True, "note": _("%(mp)s is now on the fstab tab; the old line is kept in /etc/fstab as a comment.", mp=mp)})
    if _in_block(mp):
        # Written, but something on the fstab tab didn't mount
        return jsonify({"ok": True, "note": _("%(mp)s is now on the fstab tab, but applying it reported: %(reason)s", mp=mp, reason=(r.get('stderr') or '').strip())})
    with get_db() as conn:
        conn.execute("DELETE FROM fs_mounts WHERE id = ?", (entry_id,))
    put(original)
    _run("systemctl", "daemon-reload")
    return jsonify({"error": _("Nothing was changed: %(reason)s", reason=(r.get('stderr') or r.get('stdout') or '').strip())}), 500


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return result_rc(write_fstab(), write)


register_apply("filesystems", restore_apply, "mounts", feature=None)
svc.register_mounts("Filesystems", "/filesystems/",
                    svc.paths_query("SELECT 'fstab entry', mountpoint FROM fs_mounts WHERE enabled = 1"))
# ZFS mounts its datasets itself; they are managed on the ZFS page (modules/zfs.py)
