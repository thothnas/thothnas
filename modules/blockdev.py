#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Block device helpers shared by the RAID and LVM pages, and the USB rule
of every page that puts disks together (RAID, Btrfs, bcachefs, ZFS)."""

import json
import os
import subprocess

from i18n import gettext as _, ngettext

# lsblk TYPE values a new array or volume group may be built on
USABLE_TYPES = ("disk", "part", "raid0", "raid1", "raid4", "raid5", "raid6", "raid10", "linear", "lvm", "crypt")


def _lsblk() -> list:
    r = subprocess.run(["lsblk", "-J", "-b", "-o", "PATH,TYPE,SIZE,MODEL,FSTYPE,MOUNTPOINT,RO"],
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


def free_devices(types=USABLE_TYPES) -> list:
    """Disks, partitions, arrays and volumes with nothing on them: no
    filesystem or signature, not mounted, no partitions and nothing
    stacked on top. [{"device", "size", "description"}]"""
    out, seen = [], set()

    def walk(dev):
        children = dev.get("children") or []
        name = os.path.basename(os.path.realpath(dev["path"]))
        free = (dev.get("type") in types and not dev.get("fstype") and not dev.get("mountpoint")
                and not children and not holders(dev["path"]) and str(dev.get("ro")) not in ("1", "True", "true")
                and not name.startswith(("zram", "loop", "zd", "sr", "nbd")))
        if free and dev["path"] not in seen:
            seen.add(dev["path"])
            size = int(dev.get("size") or 0)
            desc = f"{dev['path']} · {size / 1e9:.1f} GB"
            if (dev.get("model") or "").strip():
                desc += f" · {dev['model'].strip()}"
            out.append({"device": dev["path"], "size": size, "description": desc, "usb": usb(dev["path"])})
        for c in children:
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
    return ""
