#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Moving a VM to another ThothNAS (KVM / VMs › Manage › Backup / Move).

The other server is one added on the Systems page, and everything goes to it
as signed requests (modules/systems.py). The VM is shut down. This side (the
sender) reads its definition and takes out what can't come along, then sends
the disk images, the UEFI variables and the TPM's state in pieces. The other
side (the receiver) fits the definition to itself and defines the VM once
everything has arrived. The VM here is only read, and stays, with its
autostart off: deleting it is the owner's decision, after trying the copy.

A disk image goes over as it is, so snapshots inside a qcow2 stay, and only
libvirt's records of them have to be made again. The receiver writes down how
far each file got: a lost connection, a restart there or a second try goes on
from that point, as long as the file here hasn't changed since.

Its routes are the KVM section's (kvm_bp), behind its feature.
"""

import json
import logging
import os
import platform
import pwd
import re
import secrets
import shutil
import threading
import time
from urllib.parse import quote

from flask import jsonify, request

from auth import login_required
from db import get_db
from i18n import gettext as _
from modules import kvm, svc, systems
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
kvm_bp = kvm.kvm_bp

CHUNK = systems.SPOOL_MEMORY
STATE_DIR = "/var/lib/thothnas/vm-migrate"
NVRAM_DIR = "/var/lib/libvirt/qemu/nvram"
TPM_DIR = "/var/lib/libvirt/swtpm"
FW_QCOW2_DIR = "/var/lib/libvirt/qemu/firmware-qcow2"
FW_DIRS = ("/usr/share/OVMF", "/usr/share/AAVMF")
SYS_NET = "/sys/class/net"
KEEP = 48 * 3600           # an unfinished copy waits this long to be gone on with
QUIET = 300                # seconds without a piece before a copy no longer keeps the NAS on
RETRY_FOR = 600            # seconds to keep trying a server that doesn't answer
SHUTDOWN_WAIT = 300
SMALL_FILE = 256 * 1024 * 1024     # more than any UEFI variables or TPM state
POOL_TYPES = ("dir", "fs", "netfs")
ID_RE = re.compile(r"^[0-9a-f]{32}\Z")
UUID_RE = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
TPM_FILE_RE = re.compile(r"^tpm(1\.2|2)/[A-Za-z0-9_][A-Za-z0-9._-]*\Z")
LOCAL_ADDRESSES = ("127.0.0.1", "::1", "0.0.0.0", "::")


# --- The definition, on both sides ---

def _domains(snapshot):
    """The VM definitions a snapshot's XML holds."""
    return [d for tag in ("domain", "inactiveDomain") if (d := snapshot.find(tag)) is not None]


def _text(root) -> str:
    return kvm.ET.tostring(root, encoding="unicode")


def _nic_key(nic) -> str:
    """What a network adapter is connected to, as "network:default" or "bridge:br0"."""
    kind, src = nic.get("type"), nic.find("source")
    attr = {"network": "network", "bridge": "bridge", "direct": "dev"}.get(kind)
    return f"{kind}:{src.get(attr) or ''}" if attr and src is not None else ""


def _nvram_path(root) -> str:
    nvram = root.find("os/nvram")
    if nvram is None:
        return ""
    src = nvram.find("source")
    return (src.get("file") or "" if src is not None else nvram.text or "").strip()


# --- The sender ---

def _strip(root) -> list:
    """Take out of a definition what belongs to this machine; returns what,
    in words. Discs are ejected without a mention: ISOs stay here."""
    left = []
    devices = root.find("devices")
    if devices is None:
        return left
    for disk in devices.findall("disk"):
        if disk.get("device") in ("cdrom", "floppy"):
            for src in disk.findall("source"):
                disk.remove(src)
            disk.set("type", "file")
        for backing in disk.findall("backingStore"):
            disk.remove(backing)
    for hd in devices.findall("hostdev"):
        left.append(_("a device passed through from this machine (%(kind)s)", kind=(hd.get("type") or "").upper()))
        devices.remove(hd)
    for nic in devices.findall("interface"):
        if nic.get("type") == "hostdev":
            left.append(_("a network card passed through from this machine"))
            devices.remove(nic)
    for fs in devices.findall("filesystem"):
        src = fs.find("source")
        folder = (src.get("dir") or src.get("file") or "") if src is not None else ""
        left.append(_("the shared folder %(folder)s", folder=folder))
        devices.remove(fs)
    for tpm in devices.findall("tpm"):
        backend = tpm.find("backend")
        if backend is not None and backend.get("type") == "passthrough":
            left.append(_("this machine's own TPM"))
            devices.remove(tpm)
    return left


def _file(role, name, path, **more) -> dict:
    st = os.stat(path)
    return {"role": role, "name": name, "path": path, "size": st.st_size, "used": st.st_blocks * 512,
            "sig": f"{st.st_size}-{st.st_mtime_ns}", **more}


def _image_info(path, fmt):
    """qemu-img's description of an image read as fmt (never guessed: a raw
    disk's guest could write a qcow2 header that names any file here)."""
    out, err, rc = kvm._run(["qemu-img", "info", "--force-share", "--output=json", "-f", fmt, path])
    if rc != 0:
        raise ValueError(err or f"qemu-img info failed for {path}")
    return json.loads(out)


def _disk_files(root, problems) -> list:
    files, seen = [], set()
    for disk in root.findall("devices/disk"):
        if disk.get("device", "disk") in ("cdrom", "floppy"):
            continue
        target, src, driver = disk.find("target"), disk.find("source"), disk.find("driver")
        dev = target.get("dev", "") if target is not None else ""
        path = src.get("file") if src is not None and disk.get("type") == "file" else None
        if not path or disk.get("device", "disk") != "disk" or (os.path.exists(path) and not os.path.isfile(path)):
            problems.append(_("disk %(dev)s isn't an image file (it's a whole disk, a volume or on the network); "
                              "only image files can be moved", dev=dev))
            continue
        if disk.find(".//encryption") is not None or disk.find(".//auth") is not None:
            problems.append(_("disk %(dev)s needs a key that libvirt keeps on this machine", dev=dev))
            continue
        if path in seen:
            continue
        seen.add(path)
        fmt = (driver.get("type") if driver is not None else None) or "raw"
        try:
            info = _image_info(path, fmt)
            if info.get("backing-filename") or (info.get("format-specific") or {}).get("data", {}).get("data-file"):
                problems.append(_("disk %(dev)s builds on another image file (a linked clone or an external "
                                  "snapshot); make a full clone of the VM and move that", dev=dev))
                continue
            files.append(_file("disk", os.path.basename(path), path, format=fmt, dev=dev))
        except (OSError, ValueError) as e:
            problems.append(_("disk %(dev)s can't be read: %(error)s", dev=dev, error=e))
    return files


def _tpm_files(root, uuid, problems) -> list:
    backend = root.find("devices/tpm/backend")
    if backend is None or backend.get("type") != "emulator":
        return []
    if backend.find("encryption") is not None or backend.find("source") is not None:
        problems.append(_("its TPM's state is encrypted or kept in a place of its own"))
        return []
    base, files = os.path.join(TPM_DIR, uuid), []
    for folder, _dirs, names in os.walk(base):
        for n in sorted(names):
            path = os.path.join(folder, n)
            rel = os.path.relpath(path, base)
            if TPM_FILE_RE.match(rel) and os.path.isfile(path) and not os.path.islink(path):
                try:
                    owner = pwd.getpwuid(os.stat(path).st_uid).pw_name
                except KeyError:
                    owner = ""
                files.append(_file("tpm", rel, path, owner=owner))
    return files


def _state(name) -> str:
    out, _err, rc = kvm._virsh("domstate", name)
    return out.strip().lower() if rc == 0 else ""


def _is_off(name) -> bool:
    return _state(name) in ("shut off", "crashed")


def _dump(name, *args):
    out, err, rc = kvm._virsh(*args)
    if rc != 0:
        raise RuntimeError(err or f"Unable to read the definition of '{name}'")
    return kvm._parse_xml(out)


def describe(name) -> dict:
    """What there is to move of a VM, what would stay behind, and what makes
    it impossible. RuntimeError when there's no such VM."""
    # security-info: without it a display's password would be lost
    root = _dump(name, "dumpxml", name, "--inactive", "--security-info")
    uuid = (root.findtext("uuid") or "").strip()
    info = kvm._kv(kvm._virsh("dominfo", name)[0])
    problems = []
    if info.get("Persistent", "yes") != "yes":
        problems.append(_("it exists only while it runs"))
    if info.get("Managed save", "no") == "yes":
        problems.append(_("its running state is saved on this machine; start it and shut it down first"))
    left = _strip(root)
    files = _disk_files(root, problems)
    nvram = _nvram_path(root)
    if nvram and os.path.isfile(nvram):
        files.append(_file("nvram", os.path.basename(nvram), nvram))
    elif root.find("os/nvram") is not None and not nvram:
        problems.append(_("its UEFI settings aren't kept in a file"))
    files += _tpm_files(root, uuid, problems)

    snapshots = []
    names = kvm._virsh("snapshot-list", name, "--name", "--topological")[0].splitlines()
    for snap in (n.strip() for n in names):
        if not snap:
            continue
        sx = _dump(name, "snapshot-dumpxml", name, snap, "--security-info")
        if any(e.get("snapshot") == "external" for e in [*sx.findall("disks/disk"), *sx.findall("memory")]):
            problems.append(_("snapshot %(name)s is kept in separate files; delete it first", name=snap))
            continue
        for d in _domains(sx):
            _strip(d)
        snapshots.append(_text(sx))
    current, _err, rc = kvm._virsh("snapshot-current", name, "--name")
    return {"vm": name, "uuid": uuid, "xml": _text(root), "files": files, "snapshots": snapshots,
            "current": current.strip() if rc == 0 else "", "autostart": info.get("Autostart") == "enable",
            "left": left, "problems": problems}


def _payload(desc, opts) -> dict:
    return {**{k: desc[k] for k in ("vm", "uuid", "xml", "files", "snapshots", "current", "autostart")},
            **{k: opts[k] for k in ("pool", "nics", "new_machine")}}


def _options(d) -> dict:
    nics = d.get("nics") or {}
    if not isinstance(nics, dict) or not all(isinstance(x, str) for kv in nics.items() for x in kv):
        nics = {}
    return {"pool": str(d.get("pool") or ""), "nics": nics,
            **{k: svc.flag(d.get(k)) for k in ("new_machine", "leave", "shutdown", "start")}}


def _remote(d):
    try:
        return systems.remote(int(d.get("system") or 0))
    except (TypeError, ValueError):
        raise LookupError(_("choose the system to move it to"))


def _ask(remote, method, path, **kw) -> dict:
    """An answer from the other server's half of this module."""
    try:
        return remote.call(method, "/kvm/api/migrate/" + path, **kw)
    except systems.Unreachable:
        raise
    except RuntimeError as e:
        if path.startswith("check") and getattr(e, "status", None) == 404:
            raise RuntimeError(_("%(name)s has an older ThothNAS; update it first", name=remote.name))
        raise


@kvm_bp.route("/api/migrate/targets")
@login_required
def migrate_targets():
    """The systems a VM can be moved to."""
    on = systems.running_others()
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT id, name FROM systems ORDER BY name")] if on else []
    return jsonify({"on": on, "systems": rows})


@kvm_bp.route("/api/vms/<name>/migrate/check", methods=["POST"])
@login_required
def migrate_plan(name):
    """What moving this VM to a system would mean, for the dialog."""
    d = request.get_json(silent=True) or {}
    try:
        remote = _remote(d)
        desc = describe(name)
        there = _ask(remote, "POST", "check", data=_payload(desc, _options(d)))
    except LookupError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 502
    disks = [f for f in desc["files"] if f["role"] == "disk"]
    return jsonify({**{k: there.get(k) for k in ("pools", "nics", "networks", "machine", "notes")},
                    "problems": desc["problems"] + there["problems"], "left": desc["left"],
                    "running": not _is_off(name), "https": remote.https, "autostart": desc["autostart"],
                    "disks": len(disks), "used": sum(f["used"] for f in disks), "snapshots": len(desc["snapshots"])})


@kvm_bp.route("/api/vms/<name>/migrate", methods=["POST"])
@login_required
def migrate_vm(name):
    d = request.get_json(silent=True) or {}
    opts = _options(d)
    try:
        remote = _remote(d)
        desc = describe(name)
        if desc["problems"]:
            return jsonify({"error": "; ".join(desc["problems"])}), 409
        if desc["left"] and not opts["leave"]:
            return jsonify({"error": _("say first that these may stay behind: %(items)s",
                                       items=", ".join(desc["left"]))}), 409
        if not _is_off(name) and not opts["shutdown"]:
            return jsonify({"error": _("shut the VM down first")}), 409
        there = _ask(remote, "POST", "check?final=1", data=_payload(desc, opts))
    except LookupError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 502
    if there.get("problems"):
        return jsonify({"error": "; ".join(there["problems"])}), 409
    return task_response(start_task(f"Move {name} → {remote.name}",
                                    lambda task: send(task, remote, name, desc["uuid"], opts)))


class Stopped(Exception):
    pass


def _again(task, ask):
    """ask(), again and again for a while when the other server doesn't answer."""
    since, pause = None, 5
    while True:
        try:
            return ask()
        except systems.Unreachable as e:
            since = since or time.monotonic()
            if time.monotonic() - since > RETRY_FOR:
                raise
            task.write(f"{e}\nTrying again in {pause} seconds\n")
        for _i in range(pause):
            if task.cancelled:
                raise Stopped()
            time.sleep(1)
        pause = min(60, pause * 2)


def _shut_down(task, name):
    task.write(f"Asking {name} to shut down\n")
    _out, err, rc = kvm._virsh("shutdown", name)
    if rc != 0:
        raise RuntimeError(err or f"{name} can't be shut down")
    deadline = time.monotonic() + SHUTDOWN_WAIT
    while not _is_off(name):
        if task.cancelled:
            raise Stopped()
        if time.monotonic() > deadline:
            raise RuntimeError(f"{name} is still running after {SHUTDOWN_WAIT // 60} minutes. Shut it down yourself, "
                               "then start the move again.")
        time.sleep(2)


def _next_data(fd, offset, size) -> int:
    """Where the next data at or after offset starts (size when only a hole is
    left), so the empty parts of a sparse file aren't read."""
    try:
        return min(size, max(offset, os.lseek(fd, offset, os.SEEK_DATA)))
    except OSError as e:
        import errno
        return size if e.errno == errno.ENXIO else offset


def _send_file(task, remote, move_id, n, f, have):
    key, label = str(n), {"disk": f["name"], "nvram": "UEFI settings", "tpm": "TPM state"}[f["role"]]
    size, offset = f["size"], have
    task.set_progress(key, label=label, total=size, current=offset, bytes=True, state="running")
    if have:
        task.write(f"{f['name']}: going on after {have // 1048576} MB\n")

    def put(at, data):
        return _again(task, lambda: _ask(remote, "POST", f"{move_id}/chunk?file={n}&offset={at}", raw=data))
    with open(f["path"], "rb") as src:
        while offset < size:
            if task.cancelled:
                raise Stopped()
            offset = _next_data(src.fileno(), offset, size)
            if offset >= size:
                break
            src.seek(offset)
            data = src.read(min(CHUNK, size - offset))
            st = os.fstat(src.fileno())
            if not data or f"{st.st_size}-{st.st_mtime_ns}" != f["sig"]:
                raise RuntimeError(f"{f['path']} changed while it was being copied; was the VM started?")
            if data.count(0) != len(data):
                put(offset, data)
            offset += len(data)
            task.set_progress(key, current=offset)
    # Also tells the end when the last part was empty
    put(size, b"")
    task.set_progress(key, current=size, state="done")


def send(task, remote, name, uuid, opts) -> int:
    """The move itself, as a background task."""
    lock = svc.JobLock(f"vm-migrate-{uuid}")
    if not lock.acquired:
        lock.close()
        task.write(f"{name} is already being moved\n")
        return 1
    move_id = None
    with lock:
        try:
            if not _is_off(name):
                _shut_down(task, name)
            # Read again: shutting down changed the disks
            desc = describe(name)
            if desc["problems"]:
                raise RuntimeError("; ".join(desc["problems"]))
            begun = _again(task, lambda: _ask(remote, "POST", "begin", data=_payload(desc, opts)))
            move_id = begun["id"]
            task.write(f"Copying {name} to {remote.name}\n")
            for n, f in enumerate(desc["files"]):
                _send_file(task, remote, move_id, n, f, begun["have"][n])
            if not _is_off(name) or any(_file(f["role"], f["name"], f["path"])["sig"] != f["sig"] for f in desc["files"]):
                raise RuntimeError(f"{name} was started while it was being copied. Shut it down and start the move again.")
            if task.cancelled:
                raise Stopped()
            done = _again(task, lambda: _ask(remote, "POST", f"{move_id}/finish", timeout=600))
        except Stopped:
            if move_id:
                try:
                    _ask(remote, "DELETE", move_id)
                except RuntimeError as e:
                    task.write(f"{e}\n{remote.name} removes the unfinished copy by itself after two days\n")
            task.write(f"{name} is still here, unchanged\n")
            return 130
        except (RuntimeError, OSError) as e:
            task.write(f"{name} is still here and is shut down unless you started it.\n")
            if move_id:
                task.write(f"What was copied is kept on {remote.name} for two days: "
                           "start the move again and it goes on from there.\n")
            task.write(f"{e}\n")
            return 1
        move_id = None
        for line in done.get("notes") or []:
            task.write(line + "\n")
        task.write(f"{name} is now on {remote.name}\n")
        # Two running copies would share a network address and a name
        if desc["autostart"]:
            _out, err, rc = kvm._virsh("autostart", "--disable", name)
            task.write("Autostart is off for the one here\n" if rc == 0 else f"Turn autostart off for the one here: {err}\n")
        rc = _start_there(task, remote, name) if opts["start"] else 0
        task.write(f"The VM here is kept, shut down. Try the one on {remote.name}, then delete this one. "
                   "Never run both at the same time.\n")
        return rc


def _start_there(task, remote, name) -> int:
    try:
        r = remote.call("POST", f"/kvm/api/vms/{quote(name, safe='')}/command", data={"command": "start"})
        err = "" if r.get("ok") else r.get("stderr") or "unknown error"
    except RuntimeError as e:
        err = str(e)
    task.write(f"It was moved, but didn't start there: {err}\n" if err else f"Started on {remote.name}\n")
    return 1 if err else 0


# --- The receiver: does it fit here ---

def _pools() -> list:
    """This server's folders for VM disks."""
    pools = []
    for name in kvm._virsh("pool-list", "--name")[0].splitlines():
        name = name.strip()
        if not name or kvm._pool_type(name) not in POOL_TYPES:
            continue
        path = kvm._pool_path(name)
        try:
            st = os.statvfs(path)
        except (OSError, TypeError):
            continue
        pools.append({"name": name, "path": path, "free": st.f_bavail * st.f_frsize})
    return pools


def _networks() -> list:
    """What an adapter can be connected to here, as _nic_key writes it."""
    nets = [f"network:{n.strip()}" for n in kvm._virsh("net-list", "--all", "--name")[0].splitlines() if n.strip()]
    try:
        # Not those that belong to libvirt's networks or to Docker
        bridges = [f"bridge:{n}" for n in sorted(os.listdir(SYS_NET)) if os.path.isdir(os.path.join(SYS_NET, n, "bridge"))
                   and not re.match(r"^(virbr|docker|br-)", n)]
    except OSError:
        bridges = []
    return nets + bridges


def _connects(key, networks) -> bool:
    kind, _sep, name = key.partition(":")
    if key in networks:
        return True
    return kind in ("bridge", "direct") and bool(name) and "/" not in name and os.path.exists(os.path.join(SYS_NET, name))


def _firmware_source(path) -> str:
    """The packaged image a qcow2 copy of the firmware is made from, "" when there's none."""
    if os.path.dirname(path) != FW_QCOW2_DIR or not path.endswith(".qcow2"):
        return ""
    base = os.path.basename(path)[:-len(".qcow2")]
    paths = (os.path.join(d, base + ext) for d in FW_DIRS for ext in (".fd", ".raw", ".bin"))
    return next((p for p in paths if os.path.isfile(p)), "")


def _have_firmware(path) -> bool:
    return os.path.isfile(path) or bool(_firmware_source(path))


def _capabilities(root) -> tuple:
    """(emulator, "") for the VM's machine type here, or ("", libvirt's error)."""
    os_type = root.find("os/type")
    args = ["domcapabilities", "--virttype", root.get("type") or "kvm"]
    if os_type is not None and os_type.get("arch"):
        args += ["--arch", os_type.get("arch")]
    if os_type is not None and os_type.get("machine"):
        args += ["--machine", os_type.get("machine")]
    out, err, rc = kvm._virsh(*args)
    if rc != 0:
        return "", err or "unknown error"
    return (kvm._parse_xml(out).findtext("path") or "").strip(), ""


def _generic_machine(machine) -> str:
    """The newest machine of the same kind, by the name every QEMU knows it."""
    return "q35" if "q35" in machine else "virt" if machine.startswith("virt") else "pc"


def _arch_ok(root) -> bool:
    os_type, mine = root.find("os/type"), platform.machine()
    arch = os_type.get("arch", mine) if os_type is not None else mine
    return arch in {"x86_64": ("x86_64", "i686"), "aarch64": ("aarch64", "armv7l")}.get(mine, (mine,))


def _valid(d) -> tuple:
    """(definition, files) of a request to receive a VM; ValueError when it isn't one."""
    try:
        root = kvm._parse_xml(d["xml"])
        name, uuid = root.findtext("name"), root.findtext("uuid")
        files = [{"role": f["role"], "name": f["name"], "path": f["path"], "size": f["size"], "used": f["used"],
                  "sig": f["sig"], "format": f.get("format") or "", "owner": f.get("owner") or "",
                  "dev": f.get("dev") or ""} for f in d["files"]]
        ok = (root.tag == "domain" and name == d["vm"] and uuid == d["uuid"] and UUID_RE.match(uuid)
              and all(isinstance(s, str) for s in d["snapshots"]) and isinstance(d["current"], str)
              and isinstance(d.get("nics"), dict) and isinstance(d.get("pool"), str))
        for f in files:
            ok = ok and f["role"] in ("disk", "nvram", "tpm") and all(isinstance(f[k], str) for k in (
                "name", "path", "sig", "format", "owner", "dev")) and all(
                type(f[k]) is int and f[k] >= 0 for k in ("size", "used"))
            ok = ok and (f["role"] == "disk" or f["size"] <= SMALL_FILE)
            ok = ok and (f["role"] != "tpm" or bool(TPM_FILE_RE.match(f["name"])))
            ok = ok and (f["role"] != "disk" or bool(re.match(r"^[a-z0-9]+\Z", f["format"])))
    except (KeyError, TypeError, AttributeError, kvm.ET.ParseError):
        ok = False
    if not ok or kvm._vm_name_error(name):
        raise ValueError(_("that isn't a VM this ThothNAS version can take"))
    return root, files


def examine(d, final, already=0) -> dict:
    """What fits here and what doesn't. With final every choice must have
    been made; already is how much of the disks arrived in an earlier try."""
    root, files = _valid(d)
    problems, notes = [], []
    if kvm._virsh("domuuid", d["vm"])[2] == 0:
        problems.append(_("there is a VM named %(name)s there already", name=d["vm"]))
    elif kvm._virsh("domname", d["uuid"])[2] == 0:
        problems.append(_("this VM is there already, under another name"))

    machine = None
    if not _arch_ok(root):
        problems.append(_("that system has another kind of processor (%(arch)s)", arch=platform.machine()))
    else:
        err = _capabilities(root)[1]
        os_type = root.find("os/type")
        if err and os_type is not None and os_type.get("machine"):
            was = os_type.get("machine")
            os_type.set("machine", _generic_machine(was))
            err = _capabilities(root)[1]
            if not err:
                machine = {"from": was, "to": os_type.get("machine")}
                if final and not d.get("new_machine"):
                    problems.append(_("its machine type %(name)s doesn't exist there", name=was))
        if err:
            problems.append(_("it can't run there: %(error)s", error=err))

    loader = (root.findtext("os/loader") or "").strip()
    if loader and not _have_firmware(loader):
        problems.append(_("its UEFI firmware %(path)s isn't installed there", path=loader))

    networks, nics = _networks(), []
    for key in dict.fromkeys(k for n in root.findall("devices/interface") if (k := _nic_key(n))):
        fits, chosen = _connects(key, networks), d["nics"].get(key)
        nics.append({"key": key, "ok": fits})
        if chosen and chosen != key and chosen not in networks:
            problems.append(_("there is no network %(name)s there", name=chosen.partition(":")[2]))
        elif final and not chosen and not fits:
            problems.append(_("choose what to connect %(name)s to", name=key.partition(":")[2]))

    pools = _pools()
    need = sum(f["used"] for f in files if f["role"] == "disk") - already
    pool = next((p for p in pools if p["name"] == d["pool"]), None)
    if not pools:
        problems.append(_("that system has no storage pool that is a folder; add one there first"))
    elif final and not pool:
        problems.append(_("choose a storage pool"))
    elif final and pool["free"] < need:
        problems.append(_("the pool %(name)s doesn't have enough free space", name=pool["name"]))

    memory = root.find("memory")
    try:
        with open("/proc/meminfo") as f:
            total = int(f.readline().split()[1])
        if memory is not None and memory.get("unit", "KiB") == "KiB" and int(memory.text) > total:
            notes.append(_("The VM is set to use more memory than that system has."))
    except (OSError, ValueError, IndexError):
        pass
    vcpus = root.findtext("vcpu") or ""
    if vcpus.strip().isdigit() and int(vcpus) > (os.cpu_count() or 1):
        notes.append(_("The VM has more processors than that system."))
    return {"problems": problems, "notes": notes, "machine": machine, "nics": nics, "networks": networks,
            "pools": [{"name": p["name"], "free": p["free"], "enough": p["free"] >= need} for p in pools]}


def rewrite(root, paths, nics, emulator="", machine=None):
    """Fit a definition to this server. paths: where its files are now by
    where they were, nics: what to connect instead, by _nic_key."""
    os_type, nvram = root.find("os/type"), root.find("os/nvram")
    if machine and os_type is not None and os_type.get("machine") == machine["from"]:
        os_type.set("machine", machine["to"])
    if emulator and root.find("devices/emulator") is not None:
        root.find("devices/emulator").text = emulator
    if nvram is not None:
        old = _nvram_path(root)
        if old in paths:
            holder = nvram.find("source")
            if holder is not None:
                holder.set("file", paths[old])
            else:
                nvram.text = paths[old]
        if nvram.get("template") and not _have_firmware(nvram.get("template")):
            nvram.attrib.pop("template")
            nvram.attrib.pop("templateFormat", None)
    for src in root.findall("devices/disk/source"):
        if src.get("file") in paths:
            src.set("file", paths[src.get("file")])
    for nic in root.findall("devices/interface"):
        key = _nic_key(nic)
        new = nics.get(key)
        if not new or new == key:
            continue
        kind, _sep, name = new.partition(":")
        nic.set("type", kind)
        # Settings of the old connection (a switch's port, a VLAN there)
        for tag in ("source", "virtualport", "vlan", "target", "actual"):
            for el in nic.findall(tag):
                nic.remove(el)
        kvm.ET.SubElement(nic, "source", {kind: name})
    for g in root.findall("devices/graphics"):
        # An address of the other server can't be listened on here
        for el in g.findall("listen"):
            if el.get("type") == "network" or (el.get("type") == "address" and el.get("address") not in LOCAL_ADDRESSES):
                el.attrib.clear()
                el.attrib.update(type="address", address=kvm.DISPLAY_LISTEN)
                g.set("listen", kvm.DISPLAY_LISTEN)
        if g.get("listen") and g.get("listen") not in LOCAL_ADDRESSES:
            g.set("listen", kvm.DISPLAY_LISTEN)


# --- The receiver: files that are arriving ---
# One move is <id>.json in STATE_DIR (root only: the definition may hold a
# display's password). Disks arrive in their pool under a hidden name, so
# they only need renaming at the end; the small files wait in STATE_DIR.

_lock = threading.RLock()
_watcher = None
_busy = None        # the lock that says a copy is arriving (Power schedule waits for it)


def _state_path(move_id) -> str:
    return os.path.join(STATE_DIR, move_id + ".json")


def _save(move):
    move["updated"] = time.time()
    svc.write_file(_state_path(move["id"]), json.dumps(move), 0o600, makedirs=True, dir_mode=0o700)


def _load(move_id):
    if not ID_RE.match(move_id):
        return None
    try:
        with open(_state_path(move_id)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _moves() -> list:
    try:
        names = os.listdir(STATE_DIR)
    except OSError:
        return []
    return [m for n in names if n.endswith(".json") and (m := _load(n[:-5]))]


def _drop(move):
    """Forget a move and delete what arrived of it."""
    for f in move["files"]:
        try:
            os.unlink(f["tmp"])
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.warning(f"Removing {f['tmp']}: {e}")
    try:
        os.unlink(_state_path(move["id"]))
    except FileNotFoundError:
        pass


def _tidy(now=None) -> bool:
    """Delete copies nobody went on with; whether any are left."""
    global _busy
    now = time.time() if now is None else now
    with _lock:
        moves = _moves()
        for m in moves:
            if now - m["updated"] > KEEP:
                logger.info(f"Removing the unfinished copy of the VM {m['vm']}")
                _drop(m)
        if _busy and not any(m["files"] and now - m["updated"] < QUIET for m in moves):
            _busy.close()
            _busy = None
        return bool(_moves())


def _watch():
    global _watcher
    while True:
        time.sleep(60)
        with _lock:
            try:
                if _tidy():
                    continue
            except Exception:
                logger.exception("tidying up moved VMs")
                continue
            _watcher = None
            return


def start():
    """Watch over unfinished copies, while there are any (also at startup)."""
    global _watcher
    with _lock:
        if _watcher is None and _moves():
            _watcher = threading.Thread(target=_watch, name="vm-migrate", daemon=True)
            _watcher.start()


def _keep_awake():
    global _busy
    if _busy is None:
        _busy = svc.JobLock("vm-receive")


def _usable(f, old) -> bool:
    """Whether what arrived of old earlier is the start of f."""
    return (all(f[k] == old[k] for k in ("role", "name", "path", "size", "sig"))
            and os.path.isfile(old["tmp"]) and os.path.getsize(old["tmp"]) == f["size"])


@kvm_bp.route("/api/migrate/check", methods=["POST"])
@login_required
def migrate_check():
    """Asked by the other server: can this VM come here?"""
    d = request.get_json(silent=True) or {}
    try:
        with _lock:
            already = _arrived(d)
        return jsonify(examine(d, request.args.get("final") == "1", already))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


def _earlier(uuid) -> list:
    return [m for m in _moves() if m["uuid"] == uuid and m["files"]]


def _arrived(d) -> int:
    """Bytes on disk of the same VM's earlier try into the same pool."""
    total = 0
    for m in _earlier(d.get("uuid")):
        if m["pool"] == d.get("pool"):
            for f in m["files"]:
                try:
                    total += os.stat(f["tmp"]).st_blocks * 512 if f["role"] == "disk" else 0
                except OSError:
                    pass
    return total


@kvm_bp.route("/api/migrate/begin", methods=["POST"])
@login_required
def migrate_begin():
    """Make room for a VM's files; answers how much of each is here already."""
    d = request.get_json(silent=True) or {}
    with _lock:
        try:
            found = examine(d, True, _arrived(d))
            files = _valid(d)[1]
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        if found["problems"]:
            return jsonify({"error": "; ".join(found["problems"])}), 409
        folder = next(p["path"] for p in _pools() if p["name"] == d["pool"])
        earlier = _earlier(d["uuid"])
        old = [f for m in earlier if m["pool"] == d["pool"] for f in m["files"]]
        move = {"id": secrets.token_hex(16), "vm": d["vm"], "uuid": d["uuid"], "xml": d["xml"], "pool": d["pool"],
                "folder": folder, "snapshots": d["snapshots"], "current": d["current"], "nics": d["nics"],
                "new_machine": bool(d.get("new_machine")), "autostart": bool(d.get("autostart")), "files": files}
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        made = []
        try:
            for f in files:
                same = next((o for o in old if _usable(f, o)), None)
                if same:
                    f["tmp"], f["have"] = same["tmp"], same["have"]
                    old.remove(same)
                    continue
                f["tmp"] = os.path.join(folder if f["role"] == "disk" else STATE_DIR,
                                        f".thothnas-move-{secrets.token_hex(8)}.part")
                f["have"] = 0
                fd = os.open(f["tmp"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                made.append(f["tmp"])
                try:
                    os.ftruncate(fd, f["size"])
                finally:
                    os.close(fd)
            _save(move)
        except OSError as e:
            for path in made:
                os.unlink(path)
            return jsonify({"error": str(e)}), 500
        # The new try takes over from the earlier ones, whose ids end here
        kept = {f["tmp"] for f in files}
        for m in earlier:
            m["files"] = [f for f in m["files"] if f["tmp"] not in kept]
            _drop(m)
        _keep_awake()
        start()
    return jsonify({"id": move["id"], "have": [f["have"] for f in files]})


@kvm_bp.route("/api/migrate/<move_id>/chunk", methods=["POST"])
@login_required
def migrate_chunk(move_id):
    """A piece of a file. Parts left out are holes: the file was made at its
    full size. An empty piece at the end says that there's no more."""
    n, offset = request.args.get("file", -1, type=int), request.args.get("offset", -1, type=int)
    if (request.content_length or 0) > CHUNK:
        return jsonify({"error": _("that piece is too big")}), 413
    data = request.get_data()
    with _lock:
        move = _load(move_id)
        if not move:
            return jsonify({"error": _("this move was given up; start it again")}), 404
        if not 0 <= n < len(move["files"]):
            return jsonify({"error": _("there's no such file in this move")}), 400
        f = move["files"][n]
        end = offset + len(data)
        if offset < 0 or end > f["size"]:
            return jsonify({"error": _("that piece is outside the file")}), 400
        # Sent again because the first reply got lost
        if end > f["have"]:
            try:
                fd = os.open(f["tmp"], os.O_WRONLY | os.O_NOFOLLOW)
                try:
                    view = memoryview(data)
                    while view:
                        done = os.pwrite(fd, view, offset)
                        view, offset = view[done:], offset + done
                    # What is written down as arrived has to survive a power cut
                    os.fdatasync(fd)
                finally:
                    os.close(fd)
            except OSError as e:
                return jsonify({"error": str(e)}), 507
            f["have"] = end
        _save(move)
        _keep_awake()
        start()
    return jsonify({"have": f["have"]})


@kvm_bp.route("/api/migrate/<move_id>", methods=["DELETE"])
@login_required
def migrate_cancel(move_id):
    with _lock:
        move = _load(move_id)
        if move:
            _drop(move)
        _tidy()
    return jsonify({"ok": True})


def _free_name(folder, name) -> str:
    """A path in folder for a file called name, numbered when that's taken."""
    stem, ext = os.path.splitext(name)
    path, n = os.path.join(folder, name), 1
    while os.path.lexists(path):
        path, n = os.path.join(folder, f"{stem}-{n}{ext}"), n + 1
    return path


def _disk_name(f, vm) -> str:
    name = f["name"]
    if not name or name.startswith((".", "-")) or "/" in name or re.search(r"[\x00-\x1f\x7f]", name):
        name = f"{vm}-{f['dev'] if re.match(r'^[a-z]+[0-9]*$', f['dev']) else 'disk'}.{f['format']}"
    return name


def _check_image(f):
    """A disk that arrived must be whole and stand on its own. Bitmaps of the
    old server's incremental backups mean nothing here."""
    info = _image_info(f["tmp"], f["format"])
    data = (info.get("format-specific") or {}).get("data") or {}
    if info.get("backing-filename") or data.get("data-file"):
        raise ValueError(f"{f['name']} builds on another image file")
    for b in data.get("bitmaps") or []:
        kvm._run(["qemu-img", "bitmap", "--remove", "-f", f["format"], f["tmp"], b["name"]])


def _place_tpm(files, uuid):
    """Put the TPM's state where libvirt looks for it, owned by the account swtpm runs as."""
    base = os.path.join(TPM_DIR, uuid)
    if os.path.lexists(base):
        # Left by a VM that's gone: kept, as a TPM may hold a disk's key
        os.rename(base, f"{base}.old-{int(time.time())}")
    owner = None
    for name in (files[0]["owner"], "swtpm", "tss"):
        try:
            owner = pwd.getpwnam(name) if name and name != "root" else owner
        except KeyError:
            continue
        if owner:
            break
    os.makedirs(TPM_DIR, mode=0o711, exist_ok=True)
    os.mkdir(base, 0o711)
    for f in files:
        path = os.path.join(base, f["name"])
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        shutil.copyfile(f["tmp"], path)
        os.chmod(path, 0o600)
        if owner:
            os.chown(path, owner.pw_uid, owner.pw_gid)
            os.chown(os.path.dirname(path), owner.pw_uid, owner.pw_gid)


def _define_snapshots(move, change) -> list:
    """libvirt's records of the snapshots inside the disks; returns what went wrong."""
    notes = []
    for xml in move["snapshots"]:
        name = "?"
        try:
            sx = kvm._parse_xml(xml)
            name = sx.findtext("name") or "?"
            for d in _domains(sx):
                change(d)
            tmp = kvm._write_xml(_text(sx))
            try:
                args = ["snapshot-create", move["vm"], tmp, "--redefine"]
                _out, err, rc = kvm._virsh(*args, *(["--current"] if name == move["current"] else []))
            finally:
                os.unlink(tmp)
        except kvm.ET.ParseError as e:
            err, rc = str(e), 1
        if rc != 0:
            notes.append(f"Snapshot {name} couldn't be listed on the other system: {err}")
    return notes


def finish(move, machine=None) -> list:
    """Everything has arrived: put it in place and define the VM (machine: its
    machine type here, from examine). Returns notes for the log. On an error all is put back, so it can be tried again."""
    root = kvm._parse_xml(move["xml"])
    by_role = {r: [f for f in move["files"] if f["role"] == r] for r in ("disk", "nvram", "tpm")}
    for f in by_role["disk"]:
        _check_image(f)
    nvram = root.find("os/nvram")
    for path in (root.findtext("os/loader"), nvram.get("template") if nvram is not None else ""):
        source = _firmware_source((path or "").strip())
        if source and not os.path.isfile(path.strip()):
            kvm._firmware_to_qcow2(source)
    paths, renamed, copied, tpm = {}, [], [], False
    try:
        for f in by_role["disk"]:
            paths[f["path"]] = new = _free_name(move["folder"], _disk_name(f, move["vm"]))
            os.rename(f["tmp"], new)
            renamed.append((new, f["tmp"]))
        for f in by_role["nvram"]:
            os.makedirs(NVRAM_DIR, exist_ok=True)
            paths[f["path"]] = new = _free_name(NVRAM_DIR, f"{move['vm']}_VARS{os.path.splitext(f['name'])[1]}")
            copied.append(new)
            shutil.copyfile(f["tmp"], new)
            os.chmod(new, 0o600)
        if by_role["tpm"]:
            tpm = True
            _place_tpm(by_role["tpm"], move["uuid"])
        if not by_role["nvram"] and _nvram_path(root):
            # Never started, so libvirt makes the file from the template, under this name
            paths[_nvram_path(root)] = _free_name(NVRAM_DIR, os.path.basename(_nvram_path(root)))
        if machine:
            root.find("os/type").set("machine", machine["to"])
        emulator = _capabilities(root)[0]

        def change(domain):
            rewrite(domain, paths, move["nics"], emulator, machine)
        change(root)
        _out, err, rc = kvm._define(root)
        if rc != 0:
            raise RuntimeError(err or "libvirt refused the VM")
    except Exception:
        for new, tmp in renamed:
            os.rename(new, tmp)
        for path in copied:
            if os.path.exists(path):
                os.unlink(path)
        if tpm:
            shutil.rmtree(os.path.join(TPM_DIR, move["uuid"]), ignore_errors=True)
        raise
    notes = _define_snapshots(move, change)
    if move["autostart"]:
        _out, err, rc = kvm._virsh("autostart", move["vm"])
        if rc != 0:
            notes.append(f"Autostart couldn't be turned on on the other system: {err}")
    kvm._virsh("pool-refresh", move["pool"])
    return notes


@kvm_bp.route("/api/migrate/<move_id>/finish", methods=["POST"])
@login_required
def migrate_finish(move_id):
    with _lock:
        move = _load(move_id)
        if not move:
            return jsonify({"error": _("this move was given up; start it again")}), 404
        # Asked again because the first reply got lost
        if move.get("result") is not None:
            return jsonify(move["result"])
        if any(f["have"] != f["size"] for f in move["files"]):
            return jsonify({"error": _("not everything has arrived yet")}), 409
        try:
            found = examine(move, True, sum(f["used"] for f in move["files"] if f["role"] == "disk"))
            if found["problems"]:
                return jsonify({"error": "; ".join(found["problems"])}), 409
            result = {"ok": True, "notes": finish(move, found["machine"])}
        except (RuntimeError, ValueError, OSError) as e:
            logger.exception(f"Finishing the move of {move['vm']} here")
            return jsonify({"error": str(e)}), 500
        for f in move["files"]:
            if f["role"] != "disk":
                os.unlink(f["tmp"])
        logger.info(f"The VM {move['vm']} was moved here")
        _save({"id": move["id"], "vm": move["vm"], "uuid": move["uuid"], "pool": move["pool"], "files": [],
               "result": result})
        _tidy()
    return jsonify(result)
