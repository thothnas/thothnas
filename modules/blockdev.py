#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Block device helpers shared by the RAID and LVM pages, the USB rule of
every page that puts disks together (RAID, Btrfs, bcachefs, ZFS), stable
device names, and the disks other machines use over the network."""

import glob
import json
import logging
import os
import subprocess

from i18n import gettext as _, ngettext

# lsblk TYPE values a new array or volume group may be built on
USABLE_TYPES = ("disk", "part", "raid0", "raid1", "raid4", "raid5", "raid6", "raid10", "linear", "lvm", "crypt")


# Partitions without a filesystem that are still needed: BIOS boot (GRUB is in
# it), PowerPC's PReP boot, Microsoft reserved and the one ZFS puts at the end
RESERVED_PARTS = {"21686148-6449-6e6f-744e-656564454649", "9e1a2d38-c612-4316-aa26-8b49521e5a8b",
                  "e3c9e316-0b5c-4db8-817d-f92df00215ae", "6a945a3b-1dd2-11b2-99a6-080020736631"}


def _lsblk() -> list:
    # NAME has to be there: without it lsblk lists everything flat, with no
    # "children", and a disk with partitions looks empty
    r = subprocess.run(["lsblk", "-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,MODEL,FSTYPE,MOUNTPOINT,RO,PARTTYPE"],
                       capture_output=True, text=True)
    try:
        return json.loads(r.stdout).get("blockdevices", [])
    except ValueError:
        return []


SYS_BLOCK = "/sys/class/block"


def usb(path) -> bool:
    """Whether a disk, or the disk a partition is on, is connected over USB
    (a USB case or dock with a SATA disk inside counts): its place in sysfs
    is under a USB port. lsblk's HOTPLUG is also set for hot-swap SATA bays."""
    name = os.path.basename(os.path.realpath(path))
    return bool(name) and "/usb" in os.path.realpath(os.path.join(SYS_BLOCK, name))


def usb_refusal(paths) -> str:
    """Why these disks can't go into an array or pool, or "" when none is USB."""
    found = [str(p) for p in paths if usb(str(p))]
    if not found:
        return ""
    return ngettext("%(disks)s is a USB disk. USB disks can't be put together with other disks: a USB connection "
                    "drops for a moment now and then, and the array or pool then counts the disk as failed. "
                    "Connect it inside the NAS (SATA or NVMe) instead",
                    "%(disks)s are USB disks. USB disks can't be put together with other disks: a USB connection "
                    "drops for a moment now and then, and the array or pool then counts the disk as failed. "
                    "Connect them inside the NAS (SATA or NVMe) instead", len(found), disks=', '.join(found))


def holders(path) -> list:
    name = os.path.basename(os.path.realpath(path))
    d = f"/sys/class/block/{name}/holders"
    return os.listdir(d) if os.path.isdir(d) else []


def _empty(dev) -> bool:
    """Whether an lsblk entry has nothing on it. What's on top is also asked
    of sysfs: a disk taken for empty by mistake is erased."""
    return not (dev.get("fstype") or dev.get("mountpoint") or dev.get("children") or holders(dev["path"])
                or _above(_kname(dev["path"])) or (dev.get("parttype") or "").lower() in RESERVED_PARTS)


def free_devices(types=USABLE_TYPES) -> list:
    """Disks, partitions, arrays and volumes with nothing on them: no
    filesystem or signature, not mounted, no partitions, nothing stacked on
    top and not shared over the network. [{"device", "size", "description"}]"""
    out, seen, shared = [], set(), exported()

    def walk(dev):
        name = _kname(dev["path"])
        free = (dev.get("type") in types and _empty(dev) and str(dev.get("ro")) not in ("1", "True", "true")
                and not name.startswith(("zram", "loop", "zd", "sr", "nbd")) and name not in shared)
        if free and dev["path"] not in seen:
            seen.add(dev["path"])
            size = int(dev.get("size") or 0)
            desc = f"{dev['path']} · {size / 1e9:.1f} GB"
            if (dev.get("model") or "").strip():
                desc += f" · {dev['model'].strip()}"
            out.append({"device": dev["path"], "size": size, "description": desc, "usb": usb(dev["path"])})
        for c in dev.get("children") or []:
            walk(c)

    for d in _lsblk():
        walk(d)
    return sorted(out, key=lambda r: r["device"])


def in_use(path) -> str:
    """Why the device can't be taken apart, or "" when nothing uses it."""
    r = subprocess.run(["findmnt", "-rn", "-o", "TARGET", "-S", path], capture_output=True, text=True)
    if r.stdout.strip():
        return _("%(device)s is mounted at %(path)s", device=path, path=r.stdout.split()[0])
    h = holders(path)
    if h:
        return _("%(device)s is in use by %(users)s", device=path, users=', '.join(h))
    return exported_by(path)


# --- Stable names ---
# Kernel names (/dev/sdb, /dev/zd16, /dev/dm-3, /dev/md127) are handed out
# in the order devices turn up, so after a reboot /dev/sdb can be another
# disk. What a configuration keeps uses a link that follows the device.

DEV = "/dev"
BY_ID = "/dev/disk/by-id"


def by_id_names() -> dict:
    """{kernel device: its preferred /dev/disk/by-id link}. Model_serial names
    are easier to recognize than wwn-/eui. ones, and dm-name-/md-name- than
    their uuid forms."""
    best = {}
    for link in glob.glob(os.path.join(BY_ID, "*")):
        name = os.path.basename(link)
        rank = (name.startswith(("wwn-", "nvme-eui.", "nvme-nvme.", "dm-uuid-", "md-uuid-", "lvm-pv-uuid-")),
                len(name), name)
        dev = os.path.realpath(link)
        if dev not in best or rank < best[dev][0]:
            best[dev] = (rank, link)
    return {dev: link for dev, (_r, link) in best.items()}


def stable_path(path) -> str:
    """A name for a block device that stays the same after a reboot: its
    by-id link, else its /dev/zvol or /dev/mapper one. Links and anything
    that isn't a device node in /dev are kept as they are."""
    if not str(path).startswith(DEV + "/") or os.path.islink(path) or not os.path.exists(path):
        return path
    real = os.path.realpath(path)
    link = by_id_names().get(real)
    if link:
        return link
    for pattern in ("zvol/**", "mapper/*"):
        for link in sorted(glob.glob(os.path.join(DEV, pattern), recursive=True)):
            if os.path.islink(link) and os.path.realpath(link) == real:
                return link
    return path


# --- Disks shared over the network ---
# iSCSI Targets and NVMe over TCP hand a disk to another machine, which writes
# its own filesystem on it. Anything done to that disk here (formatting it,
# building a RAID or pool on it, mounting the client's filesystem, sharing it
# a second time) corrupts it, so each sharing section registers what it
# shares and the pages that use disks leave those alone.

EXPORTERS = []


def register_exports(section, url, source):
    """source() returns [(what, path)] for every device and file the section
    shares, turned on or not (files are no concern here)."""
    EXPORTERS.append((section, url, source))


def _kname(path) -> str:
    return os.path.basename(os.path.realpath(path))


def _below(name) -> set:
    """What name is made of: the disk a partition is on, the devices under a
    RAID array, LVM volume or LUKS container, and theirs."""
    out, sysdir = set(), os.path.realpath(os.path.join(SYS_BLOCK, name))
    if os.path.exists(os.path.join(sysdir, "partition")):
        out.add(os.path.basename(os.path.dirname(sysdir)))
    slaves = os.path.join(sysdir, "slaves")
    out.update(os.listdir(slaves) if os.path.isdir(slaves) else ())
    for n in list(out):
        out |= _below(n)
    return out


def _above(name) -> set:
    """What's made of name: a disk's partitions, and arrays, volumes and
    containers built on it, and theirs."""
    out, sysdir = set(), os.path.realpath(os.path.join(SYS_BLOCK, name))
    if os.path.isdir(sysdir):
        out.update(e for e in os.listdir(sysdir) if os.path.exists(os.path.join(sysdir, e, "partition")))
    hold = os.path.join(sysdir, "holders")
    out.update(os.listdir(hold) if os.path.isdir(hold) else ())
    for n in list(out):
        out |= _above(n)
    return out


def exports(skip=None) -> list:
    """[{section, url, what, path}] for every device shared (not files),
    except those of section skip."""
    out = []
    for section, url, source in EXPORTERS:
        if section == skip:
            continue
        try:
            found = source()
        except Exception:  # a section's table may not be there yet
            logging.getLogger(__name__).exception("Couldn't list the devices %s shares", section)
            continue
        out += [{"section": section, "url": url, "what": what, "path": p}
                for what, p in found if str(p).startswith(DEV + "/")]
    return out


def exported(skip=None) -> dict:
    """{kernel name: why it can't be used} for each device shared over the
    network, and every device it's made of or made into: a partition shared
    keeps its disk, a disk keeps the partitions the client made on it."""
    out = {}
    for e in exports(skip):
        name = _kname(e["path"])
        why = _("%(device)s is shared over the network by %(section)s (%(what)s); stop sharing it there first",
                device=e["path"], section=_(e["section"]), what=e["what"])
        for n in {name} | _below(name) | _above(name):
            out.setdefault(n, why)
    return out


def exported_by(path, skip=None) -> str:
    """Why path can't be used because it's shared over the network, or ""."""
    return exported(skip).get(_kname(path), "") if str(path).startswith(DEV + "/") else ""


def share_candidates() -> list:
    """Whole disks, partitions, LVM volumes and zvols another machine could be
    given: no filesystem, nothing mounted or built on them, not shared
    already. "device" is the stable name to keep in a configuration."""
    out, seen, shared = [], set(), exported()

    def walk(d):
        name = os.path.basename(d["path"])
        if d.get("type") in ("disk", "lvm", "part") and d["path"] not in seen and _empty(d) \
                and not name.startswith(("zram", "loop", "sr")) and _kname(d["path"]) not in shared:
            seen.add(d["path"])   # a volume on two disks is listed under both
            out.append({"device": stable_path(d["path"]), "path": d["path"],
                        "description": f"{d['path']} · {int(d.get('size') or 0) / 1e9:.1f} GB"
                        + (f" · {d['model'].strip()}" if (d.get("model") or "").strip() else "")})
        for k in d.get("children") or []:
            walk(k)
    for d in _lsblk():
        walk(d)
    return out
