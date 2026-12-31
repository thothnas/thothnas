#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""LIO, the kernel's own iSCSI target: the second backend of the iSCSI
Targets page (modules/tgt.py), which keeps the targets and picks the backend.

The targets become rtslib's JSON (CONFIG), which thothnas-lio.service loads
at boot with targetctl (python3-rtslib-fb). While it runs, a change is made
in place with rtslib: only targets whose settings, disks or images changed
are taken down and made again, so the others keep their initiators. LIO
allows initiators by name only (node ACLs), not by address.
"""

import copy
import functools
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import time
import uuid

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if __name__ == "__main__":  # the unit's ExecStop runs this file
    sys.path.insert(0, APP_DIR)

from modules import svc  # noqa: E402

SERVICE = "thothnas-lio"
UNIT_FILE = f"/etc/systemd/system/{SERVICE}.service"
CONFIG = "/etc/thothnas/lio.json"
MODULES_LOAD = "/etc/modules-load.d/thothnas-lio.conf"
CONFIGFS = "/sys/kernel/config/target/iscsi"
MODULES = ("target_core_mod", "target_core_iblock", "target_core_file", "iscsi_target_mod")
TARGETCTL = "/usr/bin/targetctl"
PORT = 3260
# rtslib's own test of an iSCSI name (utils.normalize_wwn): two dots after
# the date, no spaces or underscores. The kernel and tgt take more.
IQN_RE = re.compile(r"^iqn\.[0-9]{4}-[0-1][0-9]\..*\..*")
NAME_RE = re.compile(r"^(eui\.[0-9a-fA-F]{16}|naa\.[125c-fC-F][0-9a-fA-F]{15})$")


def name_ok(name) -> bool:
    """Whether rtslib takes name as a target's or initiator's name."""
    return (bool(IQN_RE.match(name)) and " " not in name and "_" not in name) or bool(NAME_RE.match(name))

UNIT = f"""# Written by ThothNAS
[Unit]
Description=ThothNAS iSCSI targets (LIO)
Requires=sys-kernel-config.mount
After=sys-kernel-config.mount network-online.target local-fs.target zfs-volumes.target zfs-mount.service
Wants=network-online.target
Conflicts=tgt.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/sbin/modprobe -a {' '.join(MODULES)}
ExecStart={TARGETCTL} restore {CONFIG}
# Sessions ended before targetctl deletes anything; "-": clear even if they don't
ExecStop=-{sys.executable} {APP_DIR}/modules/lio.py quiesce
ExecStop={TARGETCTL} clear
SyslogIdentifier=thothnas-lio

[Install]
WantedBy=multi-user.target
"""


def rtslib_installed() -> bool:
    return importlib.util.find_spec("rtslib_fb") is not None


@functools.lru_cache(maxsize=1)
def kernel_has_lio() -> bool:
    """Whether this kernel has LIO's iSCSI module, loaded or not."""
    if os.path.isdir("/sys/module/iscsi_target_mod"):
        return True
    try:
        return subprocess.run(["modinfo", "-n", "iscsi_target_mod"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _portal_address() -> str:
    """Every address: [::] takes IPv4 too, unless IPv6 is turned off. rtslib
    puts the address in the portal's configfs name as it is, and the kernel
    reads an IPv6 one there only in brackets."""
    return "[::]" if os.path.exists("/proc/net/if_inet6") else "0.0.0.0"


def _serial(iqn, index) -> str:
    """The LUN's SCSI serial: the same at every start, so Windows and VMware
    see the same disk after a restart (rtslib makes up a new one otherwise)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"thothnas-lio:{iqn.lower()}/{index}"))


def _storage_object(t, index, path) -> dict:
    name = f"tn{t['id']}_{index}"
    so = {"name": name, "dev": path, "wwn": _serial(t["iqn"], index), "write_back": False}
    try:
        block = stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        block = str(path).startswith("/dev/")
    if block:
        so.update(plugin="block", readonly=False)
    else:
        # Write-through, so a power cut can't lose what the client was told
        # is written; UNMAP punches holes, so the sparse image shrinks again
        so.update(plugin="fileio", size=os.path.getsize(path) if os.path.exists(path) else 0, aio=False,
                  attributes={"emulate_tpu": 1})
    return so


def build_config(targets) -> dict:
    """rtslib's JSON for the enabled targets: one storage object per backing
    image or device, one TPG listening on every address."""
    out_so, out_t = [], []
    for t in targets:
        if not t["enabled"]:
            continue
        luns, sos = [], []
        for index, path in enumerate(b for b in t["backing"].split(",") if b):
            so = _storage_object(t, index, path)
            sos.append(so)
            luns.append({"index": index, "storage_object": f"/backstores/{so['plugin']}/{so['name']}"})
        names = (t.get("initiators") or "").split()
        chap = bool(t.get("chap_user"))
        auth = {}
        if chap:
            auth = {"chap_userid": t["chap_user"], "chap_password": t["chap_password"]}
            if t.get("mutual_user"):
                auth.update(chap_mutual_userid=t["mutual_user"], chap_mutual_password=t["mutual_password"])
        tpg = {"tag": 1, "enable": True, "luns": luns,
               "portals": [{"ip_address": _portal_address(), "port": PORT}],
               "attributes": {"authentication": int(chap), "generate_node_acls": int(not names),
                              # Never kept after their session: a kept one was left pointing at
                              # nothing when its target was made again, and the kernel (6.12)
                              # crashed ending the next session that used it
                              "cache_dynamic_acls": 0, "demo_mode_write_protect": 0},
               "parameters": {}, "node_acls": []}
        if names:
            tpg["node_acls"] = [{"node_wwn": n, **auth,
                                 "mapped_luns": [{"index": l["index"], "tpg_lun": l["index"], "write_protect": False}
                                                 for l in luns]} for n in names]
        else:
            # Any initiator (demo mode): CHAP is the TPG's own
            tpg.update(auth)
        out_so += sos
        out_t.append({"fabric": "iscsi", "wwn": t["iqn"].lower(), "tpgs": [tpg]})
    return {"fabric_modules": [], "storage_objects": out_so, "targets": out_t}


def _so_key(so) -> tuple:
    return (so["plugin"], so["name"])


def _uses(t) -> set:
    return {tuple(l["storage_object"].split("/")[2:4]) for tpg in t["tpgs"] for l in tpg["luns"]}


def plan(old, new, live_targets, live_sos) -> dict:
    """What to take down and make again to go from old (the config last
    applied) to new, given what the kernel has now. A target is made again
    when it, or a disk or image of its, changed or isn't loaded; the rest
    are left alone, initiators and all."""
    old_so = {_so_key(s): s for s in old.get("storage_objects", [])}
    new_so = {_so_key(s): s for s in new["storage_objects"]}
    old_t = {t["wwn"]: t for t in old.get("targets", [])}
    new_t = {t["wwn"]: t for t in new["targets"]}
    so_changed = {k for k, s in new_so.items() if k not in live_sos or old_so.get(k) != s}
    t_changed = {w for w, t in new_t.items() if w not in live_targets or old_t.get(w) != t or _uses(t) & so_changed}
    return {"drop_targets": sorted(w for w in live_targets if w not in new_t or w in t_changed),
            "drop_sos": sorted(k for k in live_sos if k not in new_so or k in so_changed),
            "add_sos": [new_so[k] for k in sorted(so_changed)],
            "add_targets": [new_t[w] for w in sorted(t_changed)]}


def read_config(path=None) -> dict:
    path = path or CONFIG
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def write_config(cfg, path=None):
    """Root's alone: it holds the CHAP passwords."""
    path = path or CONFIG
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def _logged_in(tpg) -> bool:
    if _read(os.path.join(tpg, "dynamic_sessions")).strip("\0\n "):
        return True
    acls = os.path.join(tpg, "acls")
    for name in os.listdir(acls) if os.path.isdir(acls) else []:
        if "InitiatorName:" in _read(os.path.join(acls, name, "info")):
            return True
    return False


def quiesce(wwns=None, wait=20, root=None) -> bool:
    """Take targets out of use before they are deleted: their portals first,
    so initiators can't log in again, then the TPG off, then wait until the
    kernel has ended every session. Deleting a TPG while an initiator is
    still logged in or logging in again corrupts memory in Debian 13's
    kernel (6.12), which then panics. Returns whether all sessions ended."""
    root = root or CONFIGFS
    tpgs = []
    for wwn in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        base = os.path.join(root, wwn)
        if not os.path.isdir(base) or (wwns is not None and wwn not in wwns):
            continue
        tpgs += [os.path.join(base, d) for d in sorted(os.listdir(base))
                 if d.startswith("tpgt_") and os.path.isdir(os.path.join(base, d))]
    for tpg in tpgs:
        np = os.path.join(tpg, "np")
        for portal in os.listdir(np) if os.path.isdir(np) else []:
            try:
                os.rmdir(os.path.join(np, portal))
            except OSError:
                pass
        try:
            with open(os.path.join(tpg, "enable"), "w") as f:
                f.write("0")
        except OSError:
            pass
    deadline = time.monotonic() + wait
    while any(_logged_in(t) for t in tpgs):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


def reconcile(old, new, sessions, write) -> int:
    """Bring the running LIO from old to new in place."""
    from rtslib_fb import RTSRoot
    root = RTSRoot()
    # rtslib remembers the storage objects it saw for as long as the process
    # runs; targetctl (starting and stopping the service) changes them behind it
    root.invalidate_caches()
    live_t = {t.wwn: t for t in root.targets if t.fabric_module.name == "iscsi"}
    live_so = {(s.plugin, s.name): s for s in root.storage_objects}
    p = plan(old, new, set(live_t), set(live_so))
    for wwn in p["drop_targets"]:
        if sessions.get(wwn):
            write(f"Disconnecting {', '.join(sessions[wwn])} from {wwn} to apply its changes.\n")
    if p["drop_targets"] and not quiesce(set(p["drop_targets"])):
        # Deleting it now could crash the kernel; the restart's ExecStop waits again
        raise RuntimeError("initiators are still logged in")
    for wwn in p["drop_targets"]:
        live_t[wwn].delete()
    for key in p["drop_sos"]:
        live_so[key].delete()
    # restore() takes its argument apart as it goes
    errors = root.restore(copy.deepcopy({"storage_objects": p["add_sos"], "targets": p["add_targets"]}))
    for e in errors:
        write(f"{e}\n")
    for t in p["add_targets"]:
        write(f"Target {t['wwn']} {'made again' if t['wwn'] in live_t else 'added'}.\n")
    return 1 if errors else 0


def apply(targets, enabled, sessions, write) -> int:
    """Write the config and unit, then change the running target in place,
    or start or stop the service."""
    if not enabled:
        if os.path.exists(MODULES_LOAD):
            os.remove(MODULES_LOAD)
        if os.path.exists(UNIT_FILE):
            return svc.apply(SERVICE, False, write)
        return 0
    old = read_config()
    new = build_config(targets)
    write_config(new)
    write(f"Wrote {CONFIG}\n")
    with open(MODULES_LOAD, "w") as f:
        f.write("# Written by ThothNAS: iSCSI targets (LIO)\n" + "\n".join(MODULES) + "\n")
    if not os.path.exists(UNIT_FILE) or open(UNIT_FILE).read() != UNIT:
        with open(UNIT_FILE, "w") as f:
            f.write(UNIT)
        subprocess.run(["systemctl", "daemon-reload"])
    if svc.active(SERVICE):
        try:
            rc = reconcile(old, new, sessions, write)
        except Exception as e:  # rtslib's errors name what it couldn't do
            write(f"Changing the running targets failed ({e}); loading them all again.\n")
            return svc.apply(SERVICE, True, write, "restart")
        svc.systemctl("enable", SERVICE, write=write)
        return rc
    return svc.apply(SERVICE, True, write, "start")


# --- Who is connected ---

def _read(path) -> str:
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def sessions() -> list:
    """[{iqn, initiator, address}] for every logged-in initiator. Initiators
    allowed by name have their addresses in their ACL's info; those let in by
    demo mode are only named in dynamic_sessions."""
    out = []
    if not os.path.isdir(CONFIGFS):
        return out
    # Beside the targets' folders are the fabric's own files (lio_version, cpus_allowed_list...)
    for iqn in sorted(d for d in os.listdir(CONFIGFS) if os.path.isdir(os.path.join(CONFIGFS, d))):
        for tpg in sorted(d for d in os.listdir(os.path.join(CONFIGFS, iqn))
                          if d.startswith("tpgt_") and os.path.isdir(os.path.join(CONFIGFS, iqn, d))):
            base = os.path.join(CONFIGFS, iqn, tpg)
            for name in _read(os.path.join(base, "dynamic_sessions")).replace("\0", "\n").split():
                out.append({"iqn": iqn, "initiator": name, "address": ""})
            acls = os.path.join(base, "acls")
            for name in sorted(os.listdir(acls)) if os.path.isdir(acls) else []:
                info = _read(os.path.join(acls, name, "info"))
                if "No active iSCSI Session" in info or "InitiatorName:" not in info:
                    continue
                addrs = re.findall(r"^\s*Address (\S+)", info, re.M) or [""]
                out += [{"iqn": iqn, "initiator": name, "address": a} for a in addrs]
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["quiesce"]:
        sys.exit(0 if quiesce() else 1)
    sys.exit("usage: lio.py quiesce")
