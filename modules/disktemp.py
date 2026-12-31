# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Disk temperatures, for the Hardware and Temperatures pages and
bin/tn-disktemp. smartctl comes first because it can leave a sleeping disk
asleep (-n standby); without it the kernel's own sensor is used, which NVMe
disks always have and SATA disks have once the drivetemp module is loaded.
No Flask here: bin/tn-disktemp imports this from cron every minute."""

import glob
import json
import os
import re
import shutil
import subprocess

DEV_RE = re.compile(r"^/dev/[A-Za-z0-9_./:-]+$")


def _hwmon(name) -> float | None:
    """The kernel's temperature for a disk: drivetemp hangs its sensor off the
    SCSI device, nvme off the controller."""
    base = f"/sys/block/{name}/device"
    for path in sorted(glob.glob(f"{base}/hwmon/hwmon*/temp1_input") + glob.glob(f"{base}/hwmon*/temp1_input")):
        try:
            with open(path) as f:
                return round(int(f.read().strip()) / 1000, 1)
        except (OSError, ValueError):
            continue
    return None


def read(device) -> dict:
    """{"temp": °C or None, "asleep": bool} for a disk such as /dev/sda or a
    /dev/disk/by-id link."""
    if not DEV_RE.fullmatch(device or "") or ".." in device:
        return {"temp": None, "asleep": False}
    name = os.path.basename(os.path.realpath(device))
    if shutil.which("smartctl"):
        try:
            r = subprocess.run(["smartctl", "-n", "standby", "-A", "-j", device],
                               capture_output=True, text=True, timeout=15)
            data = json.loads(r.stdout or "{}")
        except (subprocess.TimeoutExpired, OSError, ValueError):
            data = {}
        temp = (data.get("temperature") or {}).get("current")
        if isinstance(temp, (int, float)):
            return {"temp": temp, "asleep": False}
        msgs = " ".join(m.get("string", "") for m in (data.get("smartctl") or {}).get("messages", []))
        if re.search(r"STANDBY|SLEEP", msgs):
            return {"temp": None, "asleep": True}
    return {"temp": _hwmon(name), "asleep": False}


def by_id(name) -> str:
    """A stable /dev/disk/by-id path for a disk, so a sensor follows the disk
    when sdX names change; /dev/<name> when it has none."""
    links = []
    for link in glob.glob("/dev/disk/by-id/*"):
        # udev escapes odd characters (\x20 for a space); those stay out of a command line
        if "-part" not in link and DEV_RE.fullmatch(link) and os.path.basename(os.path.realpath(link)) == name:
            links.append(link)
    # ata-/nvme- names carry the model and serial; wwn- and nvme-eui. don't
    links.sort(key=lambda p: (os.path.basename(p).startswith(("wwn-", "nvme-eui.", "nvme-nvme.")), p))
    return links[0] if links else f"/dev/{name}"
