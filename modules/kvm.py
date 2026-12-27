#!/usr/bin/env python3
"""KVM/libvirt module"""

import io
import os
import re
import csv
import glob
import json
import time
import shutil
import socket
import struct
import hashlib
import logging
import platform
import tempfile
import threading
import subprocess
import urllib.request
import zlib
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as _esc, quoteattr as _qa
from urllib.parse import urlencode, urlsplit

import simple_websocket
from flask import Blueprint, Response, render_template, request, jsonify, send_from_directory, session, url_for

from auth import admin_required, login_required, still_signed_in, websocket_from_here
from db import get_db
from scheduler import sync_cron, valid_cron
from tasks import start_task, start_command, run_command, task_response
from features import Feature, guard_blueprint, not_on_arm32, register
from i18n import N_, gettext as _, ngettext
from restore import register_apply
from modules import svc

logger = logging.getLogger(__name__)
kvm_bp = Blueprint("kvm", __name__)


def _kvm_in_use() -> str:
    running = []
    for uri in ("qemu:///system", "lxc:///"):
        try:
            r = subprocess.run(["virsh", "-c", uri, "list", "--name", "--state-running"],
                               capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0:
            running += r.stdout.split()
    return ngettext("guest %(names)s is running; shut it down first", "guests are running (%(names)s); shut them down first",
                    len(running), names=', '.join(running)) if running else ""


def _kvm_ready() -> bool:
    # The core tools; a missing console package shouldn't lock the page
    return all(shutil.which(c) for c in ("virsh", "virt-install", "qemu-img"))


# Memory sharing (KSM): ksmtuned merges identical guest memory pages only
# while memory runs short. Some releases also ship ksm.service, which sets
# KSM up at boot; both follow the one setting.
PREFIX = "kvm_"
DEFAULTS = {"ksm": "1", "startdelay": "0", "consoleidle": "30"}
KSM_DIR = "/sys/kernel/mm/ksm"
KSM_UNITS = ["ksm", "ksmtuned"]


def _hook_vars() -> dict:
    return {"libvirt_apparmor_local": ["usr.sbin.libvirtd", "abstractions/libvirt-qemu",
                                       "abstractions/libvirt-lxc"],
            "ksm_enabled": svc.settings(PREFIX, DEFAULTS)["ksm"] == "1", "ksm_units": KSM_UNITS}


FEATURE = register(Feature(
    id="kvm", name=N_("KVM / VMs"), section=N_("Virtualization"), icon="fa fa-server",
    needs_device="/dev/kvm",
    description=N_("Virtual machines and LXC containers with libvirt, with VNC/SPICE consoles in the browser."),
    packages=["libvirt-daemon-system", "libvirt-daemon-driver-lxc", "virtinst", "qemu-utils",
              # UEFI firmware: every arm64 VM boots it, x86 VMs when asked
              "qemu-efi-aarch64" if platform.machine() == "aarch64" else "ovmf",
              "swtpm", "novnc", "spice-html5",
              # QEMU's SPICE support is a module, only recommended (and on
              # Ubuntu not always installed): without it SPICE consoles fail
              "qemu-system-modules-spice",
              "xmlstarlet", "xz-utils", "jq", "usbutils", "pciutils",
              # osinfo-query, for the list of OS variants (virtinst only brings the database)
              "libosinfo-bin",
              # Shares identical memory between VMs when RAM runs short
              "ksmtuned"],
    # The socket first: libvirtd quits after two idle minutes, and without
    # the socket active nothing starts it again
    services=["libvirtd.socket", "libvirtd"],
    # Newer kernels refuse libvirtd its sockets under Debian's AppArmor setup
    pre_install="kvm/apparmor_unix.yml",
    post_install="kvm/post_install.yml",
    post_uninstall="kvm/apparmor_unix_remove.yml",
    hook_vars=_hook_vars,
    ready=_kvm_ready,
    in_use=_kvm_in_use,
    # Linux dropped KVM hosts on 32-bit ARM (5.7)
    unavailable=not_on_arm32("Linux can't run virtual machines on them"),
))
guard_blueprint(kvm_bp, "kvm")

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(APP_DIR, "bin")
BACKUP_LIST = "/etc/thothnas/backup-vm.list"
WS_RUN_DIR = "/run/thothnas-ws"
# A VM's display is reached through ThothNAS's web console, behind its login;
# on the network anyone could connect to it without one
DISPLAY_LISTEN = "127.0.0.1"

_QEMU_URI = "qemu:///system"
_LXC_URI = "lxc:///"

_ARCH = platform.machine()


def _virsh(*args, uri=_QEMU_URI, timeout=60):
    try:
        result = subprocess.run(
            ["virsh", "-c", uri] + list(args),
            capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except FileNotFoundError:
        return "", "virsh not found", 1
    except Exception as e:
        return "", str(e), 1


def _run(cmd, timeout=120, input=None):
    rc, out, err = svc.capture(cmd, timeout=timeout, input=input)
    return out.strip(), err.strip(), rc


def _result(out, err, rc):
    return jsonify({"ok": rc == 0, "stdout": out, "stderr": err})


def _uri():
    """Connection URI for the request: ?type=lxc selects the LXC driver."""
    return _LXC_URI if request.args.get("type") == "lxc" else _QEMU_URI


def _virt_xml(name, *args, uri=_QEMU_URI):
    return _run(["virt-xml", "--connect", uri, name] + list(args), timeout=60)


def _fmt_mem(kib_str):
    """Convert '4194304 KiB' to '4.0 GiB'."""
    try:
        kib = int(str(kib_str).split()[0])
        if kib >= 1048576:
            return f"{kib / 1048576:.1f} GiB"
        elif kib >= 1024:
            return f"{kib / 1024:.0f} MiB"
        return f"{kib} KiB"
    except Exception:
        return str(kib_str)


def _write_xml(xml, prefix="libvirt"):
    with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', prefix=prefix, delete=False) as f:
        f.write(xml)
        return f.name


def _kv(text):
    info = {}
    for line in text.splitlines():
        if ":" in line:
            k, _x, v = line.partition(":")
            info[k.strip()] = v.strip()
    return info


def _parse_xml(text):
    """Parse libvirt XML, registering its namespace prefixes so they survive re-serialization."""
    for _x, (prefix, uri) in ET.iterparse(io.StringIO(text), events=["start-ns"]):
        # ns0, ns1... are ElementTree's own names (left in XML some tool wrote
        # back without registering its prefixes) and can't be registered
        if prefix and not re.match(r"^ns\d+$", prefix):
            ET.register_namespace(prefix, uri)
    return ET.fromstring(text)


def _dom_xml(name, uri=_QEMU_URI, inactive=False):
    args = ["dumpxml", name] + (["--inactive"] if inactive else [])
    out, err, rc = _virsh(*args, uri=uri)
    if rc != 0:
        raise RuntimeError(err or f"Unable to read XML of '{name}'")
    return _parse_xml(out)


def _define(root_or_xml, uri=_QEMU_URI, kind="define"):
    xml = root_or_xml if isinstance(root_or_xml, str) else ET.tostring(root_or_xml, encoding="unicode")
    tmp = _write_xml(xml)
    try:
        return _virsh(kind, tmp, uri=uri)
    finally:
        os.unlink(tmp)


def _is_active(name, uri=_QEMU_URI):
    out, _x,_x_ = _virsh("domstate", name, uri=uri)
    return out.strip().lower() in ("running", "paused", "idle", "in shutdown")


def _live_flags(name, uri=_QEMU_URI):
    return ["--config"] + (["--live"] if _is_active(name, uri) else [])


def _pool_path(pool):
    out, _x, rc = _virsh("pool-dumpxml", pool)
    if rc != 0:
        return None
    try:
        p = ET.fromstring(out).find("target/path")
        return p.text if p is not None else None
    except ET.ParseError:
        return None


def _pool_type(pool):
    out, _x, rc = _virsh("pool-dumpxml", pool)
    if rc != 0:
        return None
    try:
        return ET.fromstring(out).get("type")
    except ET.ParseError:
        return None


def _gen_mac():
    b = os.urandom(3)
    return "52:54:00:%02x:%02x:%02x" % (b[0], b[1], b[2])


@kvm_bp.route("/")
@login_required
def index():
    with get_db() as conn:
        backups = conn.execute("SELECT * FROM kvm_backups ORDER BY name").fetchall()
    return render_template("kvm/index.html", backups=[dict(b) for b in backups], arm=_ARCH == "aarch64", emulated=not os.path.exists("/dev/kvm"))


# --- VM list ---

def _graphics_ports(root):
    ports = {}
    for g in root.findall("devices/graphics"):
        try:
            port = int(g.get("port", "-1"))
        except ValueError:
            port = -1
        ports[g.get("type")] = port if port > 0 else None
    return ports


def _has_serial(root) -> bool:
    """Whether the VM has a serial console libvirt can attach to. Whether
    anything shows on it is up to the guest (Linux: console=ttyS0)."""
    return any(d.get("type") == "pty" for d in root.findall("devices/serial") + root.findall("devices/console"))


def serial_consoles() -> list:
    """Running VMs with a serial console, for the Terminal page."""
    out, _x, rc = _virsh("list", "--name", "--state-running", timeout=15)
    names = [n.strip() for n in out.splitlines() if n.strip()] if rc == 0 else []
    found = []
    for name in names:
        try:
            if _has_serial(_dom_xml(name)):
                found.append(name)
        except RuntimeError:
            pass
    return found


def _get_vm_list():
    out, _x, rc = _virsh("list", "--all", "--name")
    if rc != 0:
        return []
    vms = []
    for name in [n.strip() for n in out.splitlines() if n.strip()]:
        info = _kv(_virsh("dominfo", name)[0])
        snap_out, _x,_x_ = _virsh("snapshot-list", name, "--name")
        graphics, serial = {}, False
        try:
            root = _dom_xml(name)
            graphics, serial = _graphics_ports(root), _has_serial(root)
        except Exception:
            pass
        vms.append({
            "name": name,
            "state": info.get("State", ""),
            "vcpus": info.get("CPU(s)", "—"),
            "memory": _fmt_mem(info.get("Used memory", info.get("Max memory", ""))),
            "autostart": info.get("Autostart", "disable"),
            "persistent": info.get("Persistent", "yes"),
            "snapshots": len([s for s in snap_out.splitlines() if s.strip()]),
            "graphics": graphics,
            "serial": serial,
        })
    return vms


@kvm_bp.route("/api/vms")
@login_required
def list_vms():
    return jsonify(_get_vm_list())


@kvm_bp.route("/api/vmnames")
@login_required
def list_vm_names():
    out, _x,_x_ = _virsh("list", "--all", "--name")
    return jsonify([n.strip() for n in out.splitlines() if n.strip()])


# --- VM create ---

@kvm_bp.route("/api/vms", methods=["POST"])
@login_required
def create_vm():
    d = request.json or {}
    name = d.get("name", "").strip()
    if not name:
        return jsonify({"error": _("name required")}), 400
    if _vm_name_error(name):
        return jsonify({"error": _vm_name_error(name)}), 400

    try:
        vcpus, memory, disk_size = int(d.get("vcpus", 1)), int(d.get("memory", 1)), int(d.get("disk_size", 10))
    except (TypeError, ValueError):
        return jsonify({"error": _("CPUs, memory and disk size are numbers")}), 400
    if vcpus < 1 or memory < 1 or disk_size < 1:
        return jsonify({"error": _("CPUs, memory and disk size must be at least 1")}), 400
    memory_mib = memory * 1024 if d.get("memory_unit", "GiB") == "GiB" else memory
    net_type = d.get("net_type", "network")
    network = d.get("network", "default")
    net_model = d.get("net_model", "virtio")
    disk_bus = d.get("disk_bus", "virtio")
    disk_format = d.get("disk_format", "qcow2")
    disk_pool = d.get("disk_pool", "")
    disk_unit = d.get("disk_unit", "G")
    # The install disc, and a second one for drivers (virtio-win for Windows)
    iso_paths = [p for p in (str(d.get(k) or "").strip() for k in ("iso", "iso2")) if p]
    use_uefi = bool(d.get("uefi", False))
    secure_boot = use_uefi and bool(d.get("secure_boot", False))
    use_tpm = bool(d.get("tpm", False))
    graphics = d.get("graphics", "vnc" if d.get("vnc", True) else "none")
    cpu_mode = d.get("cpu_mode", "host-passthrough")
    if cpu_mode not in ("host-passthrough", "host-model"):
        return jsonify({"error": _("unknown CPU model")}), 400
    if not os.path.exists("/dev/kvm"):
        # Without KVM (a VM with no nested virtualization) QEMU emulates the
        # CPU, and can't copy the host's: the most capable emulated one instead
        cpu_mode = "maximum"
    elif _ARCH == "aarch64":
        # KVM on ARM can only hand the guest the host's own CPU
        cpu_mode = "host-passthrough"
    disk_path = d.get("disk_path", "").strip()

    os_variant = str(d.get("os") or "").strip() or "generic"
    if os_variant != "generic":
        if not OS_VARIANT_RE.match(os_variant):
            return jsonify({"error": _("invalid OS variant")}), 400
        if shutil.which("osinfo-query") and not _osinfo(f"short-id={os_variant}"):
            return jsonify({"error": _("unknown OS variant %(name)s", name=os_variant)}), 400

    created_vol = None
    if disk_pool and not disk_path:
        vol_name = f"{name}.{disk_format}"
        out, err, rc = _virsh("vol-create-as", disk_pool, vol_name,
                              f"{disk_size}{disk_unit}", "--format", disk_format)
        if rc != 0:
            return jsonify({"error": _("Failed to create volume: %(error)s", error=err)}), 500
        vol_out, _x,_x_ = _virsh("vol-path", vol_name, "--pool", disk_pool)
        disk_path = vol_out.strip()
        created_vol = (disk_pool, vol_name)

    xml, err, rc = _run(_virt_install_args(
        name=name, vcpus=vcpus, memory_mib=memory_mib, os_variant=os_variant, cpu_mode=cpu_mode,
        disk_path=disk_path, disk_bus=disk_bus, iso_paths=iso_paths, net_type=net_type, network=network,
        net_model=net_model, uefi=use_uefi, secure_boot=secure_boot, tpm=use_tpm, graphics=graphics))
    out = ""
    if rc == 0:
        out, err, rc = _define(xml)
    if rc != 0:
        # Don't leave behind a disk made for a VM that doesn't exist
        if created_vol:
            _virsh("vol-delete", created_vol[1], "--pool", created_vol[0])
        return _result(out, err, rc)
    if d.get("autostart"):
        _virsh("autostart", name)
    if d.get("start"):
        o2, e2, rc2 = _virsh("start", name)
        if rc2 != 0:
            err = (err + "\n" + e2).strip()
    return _result(out, err, rc)


def _vm_name_error(name) -> str:
    """libvirt takes almost any name, but virsh would read one starting with
    - as an option, and names end up in file names."""
    if not name or name.startswith("-") or "/" in name or re.search(r"[\x00-\x1f\x7f]", name):
        return "VM name: no / or control characters, and not starting with -"
    return ""


def _vopt(value) -> str:
    """A value inside a virt-install option string. Commas separate options
    there and the string is split like a shell line, so the value is quoted."""
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _virt_install_args(name, vcpus, memory_mib, os_variant, cpu_mode, disk_path, disk_bus, iso_paths,
                       net_type, network, net_model, uefi, secure_boot, tpm, graphics) -> list:
    """virt-install arguments that print the new VM's XML (defined after with
    virsh). The OS variant picks the defaults this doesn't set: video, input,
    USB and RNG."""
    arm = _ARCH == "aarch64"
    windows = os_variant.startswith("win")
    args = ["virt-install", "--connect", _QEMU_URI, "--print-xml", "--install", "no_install=yes",
            "--name", name, "--arch", _ARCH, "--machine", "virt" if arm else "q35",
            "--memory", str(memory_mib), "--memballoon", "none",
            "--osinfo", f"name={os_variant}",
            # Windows counts sockets against its license, so all vCPUs are cores of one
            "--vcpus", f"{vcpus},sockets=1,cores={vcpus},threads=1" if windows else str(vcpus),
            # and expects the hardware clock in local time
            "--clock", "offset=localtime" if windows else "offset=utc",
            # mode= because virt-install takes a bare "maximum" for a CPU model's name
            "--cpu", f"mode={cpu_mode},check=none" + (",migratable=off" if cpu_mode == "host-passthrough" else "")]

    boot = "hd,cdrom,network"
    if uefi or arm:
        boot += ",uefi"
        if secure_boot:
            boot += (",firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes"
                     ",firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes")
            args += ["--features", "smm.state=on"]
    args += ["--boot", boot]

    if disk_path:
        args += ["--disk", f"path={_vopt(disk_path)},device=disk,bus={_vopt(disk_bus)},cache=none,io=native"]
    for iso in iso_paths:
        args += ["--disk", f"path={_vopt(iso)},device=cdrom,bus={'scsi' if arm else 'sata'},readonly=on"]
    if arm or disk_bus == "scsi":
        args += ["--controller", "type=scsi,model=virtio-scsi"]

    source = "bridge" if net_type == "bridge" else "network"
    args += ["--network", f"{source}={_vopt(network)},model={_vopt(net_model)}"]

    # The guest agent's channel, which virt-install only adds for systems
    # libosinfo knows run the agent (Windows does, with virtio-win)
    args += ["--channel", "unix,target.type=virtio,target.name=org.qemu.guest_agent.0"]
    # virt-install adds a serial console itself
    if graphics in ("vnc", "spice"):
        args += ["--graphics", f"{graphics},listen={DISPLAY_LISTEN}"]
    else:
        args += ["--graphics", "none"]
    # It also adds a sound card (3.1+) and, with UEFI or Windows 11, a TPM (4.0+)
    args += ["--sound", "none"]
    args += ["--tpm", f"backend.type=emulator,backend.version=2.0,model={'tpm-tis' if arm else 'tpm-crb'}"
             if tpm else "none"]
    return args


@kvm_bp.route("/api/vms/<name>", methods=["DELETE"])
@login_required
def delete_vm(name):
    remove_storage = request.args.get("storage", "false").lower() == "true"
    _stop_console(name)
    if _is_active(name):
        _virsh("destroy", name)
    args = ["undefine", name, "--nvram", "--managed-save",
            "--snapshots-metadata", "--checkpoints-metadata"]
    if remove_storage:
        # Only real disks - never ISOs or host devices attached as cdrom
        try:
            targets = [d.find("target").get("dev") for d in _dom_xml(name).findall("devices/disk")
                       if d.get("device") == "disk" and d.get("type") in ("file", "volume")
                       and d.find("target") is not None]
        except RuntimeError:
            targets = []
        if targets:
            args += ["--storage", ",".join(targets)]
    out, err, rc = _virsh(*args)
    if rc != 0 and "--nvram" in err:
        args.remove("--nvram")
        out, err, rc = _virsh(*args)
    return _result(out, err, rc)


@kvm_bp.route("/api/vms/<name>/clone", methods=["POST"])
@login_required
def clone_vm(name):
    d = request.json or {}
    newname = d.get("newname", "").strip()
    if not newname:
        return jsonify({"error": _("newname required")}), 400
    if _vm_name_error(newname):
        return jsonify({"error": _vm_name_error(newname)}), 400
    if d.get("linked"):
        cmd = [os.path.join(BIN_DIR, "tn-linked-clone"), "-c", newname, "-v", name]
        return task_response(start_command(f"Linked clone {name} → {newname}", cmd))
    cmd = ["virt-clone", "--original", name, "--name", newname, "--auto-clone"]
    return task_response(start_command(f"Clone {name} → {newname}", cmd))


@kvm_bp.route("/api/vms/<name>/command", methods=["POST"])
@login_required
def vm_command(name):
    cmd = (request.json or {}).get("command")
    uri = _uri()
    valid = {
        "start": ["start", name],
        "shutdown": ["shutdown", name],
        "destroy": ["destroy", name],
        "reboot": ["reboot", name],
        "suspend": ["suspend", name],
        "resume": ["resume", name],
        "reset": ["reset", name],
    }
    if cmd not in valid:
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    if cmd == "destroy":
        _stop_console(name)
    out, err, rc = _virsh(*valid[cmd], uri=uri)
    return _result(out, err, rc)


@kvm_bp.route("/api/vms/<name>/autostart", methods=["POST"])
@login_required
def vm_autostart(name):
    enable = (request.json or {}).get("enable", True)
    args = ["autostart"] + ([] if enable else ["--disable"]) + [name]
    out, err, rc = _virsh(*args, uri=_uri())
    return jsonify({"ok": rc == 0, "stderr": err})


@kvm_bp.route("/api/vms/<name>/info")
@login_required
def vm_info(name):
    info_out, err, rc = _virsh("dominfo", name)
    if rc != 0:
        return jsonify({"error": err}), 404
    info = _kv(info_out)
    info["_interfaces"] = _virsh("domiflist", name)[0]
    info["_disks"] = _virsh("domblklist", "--details", name)[0]
    return jsonify(info)


@kvm_bp.route("/api/vms/<name>/xml")
@login_required
def vm_xml(name):
    inactive = ["--inactive"] if request.args.get("inactive") else []
    out, err, rc = _virsh("dumpxml", name, *inactive, uri=_uri())
    if rc != 0:
        return jsonify({"error": err}), 404
    return jsonify({"xml": out})


@kvm_bp.route("/api/vms/<name>/xml", methods=["PUT"])
@login_required
def set_vm_xml(name):
    xml = (request.json or {}).get("xml", "")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        return jsonify({"error": _("Invalid XML: %(error)s", error=e)}), 400
    if (root.findtext("name") or "") != name:
        return jsonify({"error": _("The <name> element must not be changed")}), 400
    out, err, rc = _define(xml, uri=_uri())
    return _result(out, err, rc)


# --- VM details / editing ---

def _disk_source(disk):
    src = disk.find("source")
    if src is None:
        return ""
    for attr in ("file", "dev", "volume", "name", "dir"):
        if src.get(attr):
            return src.get(attr)
    return ""


def _boot_devices(root):
    """Devices that can carry a per-device <boot order>, keyed by a stable id."""
    devices = {}
    for disk in root.findall("devices/disk"):
        tgt = disk.find("target")
        if tgt is None or not tgt.get("dev"):
            continue
        cdrom = disk.get("device") == "cdrom"
        devices["disk:" + tgt.get("dev")] = {
            "node": disk, "type": "cdrom" if cdrom else "hd",
            "description": f"{'CD-ROM' if cdrom else 'Disk'} {tgt.get('dev')} - {_disk_source(disk) or 'empty'}",
        }
    for nic in root.findall("devices/interface"):
        mac = nic.find("mac")
        if mac is None or not mac.get("address"):
            continue
        src = nic.find("source")
        source = ""
        if src is not None:
            source = src.get("bridge") or src.get("network") or src.get("dev") or ""
        model = nic.find("model")
        devices["net:" + mac.get("address")] = {
            "node": nic, "type": "network",
            "description": f"Network {model.get('type') if model is not None else ''} - "
                           f"{nic.get('type')} {source} ({mac.get('address')})",
        }
    for i, hd in enumerate(root.findall("devices/hostdev")):
        devices[f"hostdev:{i}"] = {"node": hd, "type": "hostdev",
                                   "description": _hostdev_desc(hd)}
    return devices


def _hostdev_desc(hd):
    src = hd.find("source")
    if src is None:
        return "hostdev"
    if hd.get("type") == "pci":
        a = src.find("address")
        if a is None:
            return "PCI"
        return "PCI %04x:%02x:%02x.%x" % tuple(int(a.get(k, "0"), 16)
                                              for k in ("domain", "bus", "slot", "function"))
    vendor, product = src.find("vendor"), src.find("product")
    if vendor is not None and product is not None:
        return "USB %s:%s" % (vendor.get("id", "").replace("0x", ""),
                              product.get("id", "").replace("0x", ""))
    a = src.find("address")
    if a is not None:
        return "USB Bus %03d Device %03d" % (int(a.get("bus", "0")), int(a.get("device", "0")))
    return "USB"


@kvm_bp.route("/api/vms/<name>/details")
@login_required
def vm_details(name):
    uri = _uri()
    try:
        root = _dom_xml(name, uri)
        inactive = _dom_xml(name, uri, inactive=True)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 404
    info = _kv(_virsh("dominfo", name, uri=uri)[0])
    os_el = root.find("os")
    type_el = os_el.find("type") if os_el is not None else None
    loader = os_el.find("loader") if os_el is not None else None
    cpu = root.find("cpu")
    mem = root.find("memory")
    mem_kib = int(mem.text) if mem is not None and mem.text else 0
    unit = (mem.get("unit") or "KiB") if mem is not None else "KiB"
    mem_kib *= {"KiB": 1, "k": 1, "MiB": 1024, "M": 1024, "GiB": 1048576, "G": 1048576}.get(unit, 1)

    disks = []
    for disk in root.findall("devices/disk"):
        tgt, drv = disk.find("target"), disk.find("driver")
        disks.append({
            "device": disk.get("device"),
            "type": disk.get("type"),
            "target": tgt.get("dev") if tgt is not None else "",
            "bus": tgt.get("bus") if tgt is not None else "",
            "source": _disk_source(disk),
            "format": drv.get("type") if drv is not None else "",
        })
    nics = []
    for nic in root.findall("devices/interface"):
        src, model, mac, tgt = nic.find("source"), nic.find("model"), nic.find("mac"), nic.find("target")
        nics.append({
            "type": nic.get("type"),
            "source": (src.get("network") or src.get("bridge") or src.get("dev") or "") if src is not None else "",
            "model": model.get("type") if model is not None else "",
            "mac": mac.get("address") if mac is not None else "",
            "target": tgt.get("dev") if tgt is not None else "",
        })
    hostdevs = [{"index": i, "type": hd.get("type"), "description": _hostdev_desc(hd)}
                for i, hd in enumerate(root.findall("devices/hostdev"))]
    filesystems = []
    for fs in root.findall("devices/filesystem"):
        src, tgt, drv = fs.find("source"), fs.find("target"), fs.find("driver")
        target = tgt.get("dir") if tgt is not None else ""
        if target == "/":
            continue
        filesystems.append({
            "source": src.get("dir") if src is not None else "",
            "target": target,
            "driver": drv.get("type") if drv is not None else "9p",
        })
    graphics = [{"type": g.get("type"), "port": g.get("port"), "listen": g.get("listen", "")}
                for g in root.findall("devices/graphics")]

    devices = _boot_devices(inactive)
    orders = {}
    for did, dev in devices.items():
        b = dev["node"].find("boot")
        if b is not None and b.get("order"):
            orders[did] = int(b.get("order"))
    order = sorted(orders, key=orders.get)
    if not order and os_el is not None:
        for b in inactive.findall("os/boot"):
            for did, dev in devices.items():
                if dev["type"] == b.get("dev") and did not in order:
                    order.append(did)
                    break
    bootmenu = inactive.find("os/bootmenu")

    return jsonify({
        "name": name,
        "uuid": root.findtext("uuid"),
        "state": info.get("State", ""),
        "autostart": info.get("Autostart", "disable") == "enable",
        "arch": type_el.get("arch") if type_el is not None else "",
        "machine": type_el.get("machine") if type_el is not None else "",
        "firmware": "efi" if ((os_el is not None and os_el.get("firmware") == "efi") or
                              (loader is not None and loader.get("type") == "pflash")) else "bios",
        "vcpus": int(root.findtext("vcpu") or 1),
        "memory_kib": mem_kib,
        "cpu_mode": cpu.get("mode") if cpu is not None else "",
        "migratable": cpu.get("migratable", "on") == "on" if cpu is not None else True,
        # From the saved definition, so a change waiting for the next boot shows
        "sharepages": inactive.find("memoryBacking/nosharepages") is None,
        "description": root.findtext("description") or "",
        "disks": disks,
        "nics": nics,
        "hostdevs": hostdevs,
        "filesystems": filesystems,
        "graphics": graphics,
        "boot": {
            "devices": [{"id": k, "description": v["description"]} for k, v in devices.items()],
            "order": order,
            "bootmenu": bootmenu is not None and bootmenu.get("enable") == "yes",
        },
    })


@kvm_bp.route("/api/vms/<name>/notes", methods=["PUT"])
@login_required
def set_notes(name):
    notes = (request.json or {}).get("notes", "")
    uri = _uri()
    out, err, rc = _virsh("desc", "--domain", name, *_live_flags(name, uri), "--new-desc", notes, uri=uri)
    return _result(out, err, rc)


@kvm_bp.route("/api/vms/<name>/cpumem", methods=["POST"])
@login_required
def set_cpu_memory(name):
    d = request.json or {}
    uri = _uri()
    errors = []
    if d.get("vcpus"):
        vcpus = int(d["vcpus"])
        root = _dom_xml(name, uri, inactive=True)
        topo = root.find("cpu/topology")
        if topo is not None:
            topo.set("dies", "1")
            topo.set("sockets", "1")
            topo.set("threads", "1")
            topo.set("cores", str(vcpus))
            root.find("vcpu").text = str(vcpus)
            _x, err, rc = _define(root, uri)
            if rc != 0:
                errors.append(err)
        else:
            for args in (["setvcpus", name, str(vcpus), "--config", "--maximum"],
                         ["setvcpus", name, str(vcpus), "--config"]):
                _x, err, rc = _virsh(*args, uri=uri)
                if rc != 0:
                    errors.append(err)
                    break
    if d.get("memory"):
        mult = 1048576 if d.get("memory_unit", "MiB") == "GiB" else 1024
        kib = str(int(float(d["memory"]) * mult))
        for args in (["setmaxmem", name, kib, "--config"], ["setmem", name, kib, "--config"]):
            _x, err, rc = _virsh(*args, uri=uri)
            if rc != 0:
                errors.append(err)
                break
    msg = "\n".join(e for e in errors if e)
    return jsonify({"ok": not errors, "stderr": msg,
                    "stdout": "Changes apply on next boot" if not errors else ""})


@kvm_bp.route("/api/vms/<name>/migratable", methods=["POST"])
@login_required
def set_migratable(name):
    root = _dom_xml(name, inactive=True)
    cpu = root.find("cpu")
    if cpu is None or cpu.get("mode") != "host-passthrough":
        return jsonify({"error": _("Only applies to VMs with a host-passthrough CPU")}), 400
    cpu.set("migratable", "on" if (request.json or {}).get("migratable") else "off")
    return _result(*_define(root))


@kvm_bp.route("/api/vms/<name>/sharepages", methods=["POST"])
@login_required
def set_sharepages(name):
    """Keep this VM's memory out of KSM (<nosharepages/>), say for a guest
    you don't trust. Takes effect when the VM next starts."""
    root = _dom_xml(name, inactive=True)
    mb = root.find("memoryBacking")
    if svc.flag((request.json or {}).get("share")):
        if mb is not None:
            for el in mb.findall("nosharepages"):
                mb.remove(el)
            if not len(mb):
                root.remove(mb)
    else:
        if mb is None:
            mb = ET.SubElement(root, "memoryBacking")
        if mb.find("nosharepages") is None:
            ET.SubElement(mb, "nosharepages")
    return _result(*_define(root))


# --- Disks ---

@kvm_bp.route("/api/vms/<name>/disks")
@login_required
def vm_disks(name):
    out, err, rc = _virsh("domblklist", "--details", name)
    if rc != 0:
        return jsonify({"error": err}), 500
    disks = []
    for line in out.splitlines()[2:]:
        parts = line.split(None, 3)
        if len(parts) >= 3:
            disks.append({
                "type": parts[0],
                "device": parts[1],
                "target": parts[2],
                "source": parts[3].strip() if len(parts) > 3 else "",
            })
    return jsonify(disks)


def _next_disk_name(vm, path, fmt):
    for i in range(1, 100):
        cand = f"{vm}-disk{i}.{fmt}"
        if not os.path.exists(os.path.join(path, cand)):
            return cand
    return None


@kvm_bp.route("/api/vms/<name>/disks", methods=["POST"])
@login_required
def attach_disk(name):
    d = request.json or {}
    mode = d.get("mode", "existing")
    bus = d.get("bus", "virtio")
    fmt_opt = ""

    if mode == "new":
        pool = d.get("pool", "")
        fmt = d.get("format", "qcow2")
        size = int(d.get("size", 10))
        unit = d.get("unit", "G")
        if not pool:
            return jsonify({"error": _("pool required")}), 400
        volname = (d.get("volname") or "").strip()
        if _pool_type(pool) == "logical":
            vg_out, _x,_x_ = _virsh("pool-dumpxml", pool)
            vg = ET.fromstring(vg_out).findtext("source/name") or pool
            volname = volname or f"{name}-disk{int(time.time())}"
            out, err, rc = _run(["lvcreate", "-y", "-L", f"{size}{unit}", "-n", volname, vg])
            if rc != 0:
                return _result(out, err, rc)
            path = f"/dev/{vg}/{volname}"
        else:
            ppath = _pool_path(pool)
            if not ppath:
                return jsonify({"error": _("Cannot determine path of pool %(name)s", name=pool)}), 400
            if volname:
                volname = re.sub(r"\.(qcow2|raw)$", "", volname) + f".{fmt}"
            else:
                volname = _next_disk_name(name, ppath, fmt)
            path = os.path.join(ppath, volname)
            if os.path.exists(path):
                return jsonify({"error": _("%(path)s already exists", path=path)}), 400
            out, err, rc = _run(["qemu-img", "create", "-f", fmt, path, f"{size}{unit}"])
            if rc != 0:
                return _result(out, err, rc)
            _virsh("pool-refresh", pool)
            fmt_opt = f",format={fmt}"
        opts = f"path={path},target.bus={bus}{fmt_opt},cache=none,io=native"
    elif mode == "existing":
        path = d.get("path", "").strip()
        if not path:
            return jsonify({"error": _("disk path required")}), 400
        fmt = d.get("format") or ("qcow2" if path.endswith(".qcow2") else "raw")
        opts = f"path={path},target.bus={bus},format={fmt},cache=none,io=native"
    elif mode == "host":
        path = d.get("path", "").strip()
        if not path:
            return jsonify({"error": _("device required")}), 400
        opts = f"path={path},device=disk,bus={bus},cache=none,io=native"
    elif mode == "cdrom":
        path = d.get("path", "").strip()
        root = _dom_xml(name)
        os_type = root.find("os/type")
        q35 = os_type is not None and "q35" in (os_type.get("machine") or "")
        cbus = "scsi" if _ARCH == "aarch64" else ("sata" if q35 or root.find("os/loader") is not None else "ide")
        opts = f"device=cdrom,bus={cbus}" + (f",path={path}" if path else "")
    elif mode == "hostcdrom":
        path = d.get("path", "").strip()
        opts = f"path={path},device=cdrom"
    else:
        return jsonify({"error": _("Unknown mode %(name)s", name=mode)}), 400

    if mode in ("new", "existing"):
        serial = re.sub(r"[^a-zA-Z0-9_\-]", "", d.get("serial") or "")
        wwn = re.sub(r"[^a-fA-F0-9]", "", re.sub(r"^0x", "", d.get("wwn") or "", flags=re.I))
        if serial:
            opts += f",serial={serial}"
        if wwn:
            opts += f",wwn={wwn}"
    return _result(*_virt_xml(name, "--add-device", "--disk", opts))


@kvm_bp.route("/api/vms/<name>/disks/<target>", methods=["DELETE"])
@login_required
def detach_disk(name, target):
    args = ["detach-disk", name, target, "--persistent"] + _live_flags(name)
    return _result(*_virsh(*args))


@kvm_bp.route("/api/vms/<name>/disks/<target>/media", methods=["POST"])
@login_required
def change_media(name, target):
    d = request.json or {}
    args = ["change-media", name, target]
    if d.get("eject") or not d.get("source"):
        args += ["--eject"] + (["--force"] if d.get("force") else [])
    else:
        args += [d["source"], "--update"]
    args += _live_flags(name)
    return _result(*_virsh(*args))


@kvm_bp.route("/api/vms/<name>/disks/<target>/resize", methods=["POST"])
@login_required
def resize_disk(name, target):
    d = request.json or {}
    amount = int(d.get("amount", 0))
    unit = d.get("unit", "G")
    if amount == 0:
        return jsonify({"error": _("amount required")}), 400
    root = _dom_xml(name)
    path = ""
    for disk in root.findall("devices/disk"):
        tgt = disk.find("target")
        if tgt is not None and tgt.get("dev") == target:
            path = _disk_source(disk)
    if not path:
        return jsonify({"error": _("Disk %(name)s not found", name=target)}), 404
    if _is_active(name):
        if amount < 0:
            return jsonify({"error": _("Shrinking requires the VM to be powered off")}), 400
        info = _kv(_virsh("domblkinfo", name, target)[0])
        mult = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}.get(unit, 1024 ** 3)
        new_size = int(info.get("Capacity", "0")) + amount * mult
        return _result(*_virsh("blockresize", name, target, f"{new_size}B"))
    args = ["qemu-img", "resize"] + (["--shrink"] if amount < 0 else [])
    sign = "-" if amount < 0 else "+"
    return _result(*_run(args + [path, f"{sign}{abs(amount)}{unit}"]))


# --- NICs ---

@kvm_bp.route("/api/vms/<name>/nics", methods=["POST"])
@login_required
def add_nic(name):
    d = request.json or {}
    uri = _uri()
    ntype = "bridge" if d.get("type") == "bridge" else "network"
    source = (d.get("bridge") if ntype == "bridge" else d.get("network")) or ""
    if not source:
        return jsonify({"error": _("network or bridge required")}), 400
    args = ["attach-interface", "--domain", name, "--type", ntype, "--source", source,
            "--model", d.get("model") or "virtio", "--mac", d.get("mac") or _gen_mac()]
    args += _live_flags(name, uri)
    return _result(*_virsh(*args, uri=uri))


@kvm_bp.route("/api/vms/<name>/nics/<mac>", methods=["DELETE"])
@login_required
def remove_nic(name, mac):
    uri = _uri()
    root = _dom_xml(name, uri)
    ntype = None
    for nic in root.findall("devices/interface"):
        m = nic.find("mac")
        if m is not None and m.get("address", "").lower() == mac.lower():
            ntype = nic.get("type")
    if not ntype:
        return jsonify({"error": _("NIC %(name)s not found", name=mac)}), 404
    args = ["detach-interface", "--domain", name, "--type", ntype, "--mac", mac,
            "--persistent"] + _live_flags(name, uri)
    return _result(*_virsh(*args, uri=uri))


# --- Boot order ---

@kvm_bp.route("/api/vms/<name>/boot", methods=["PUT"])
@login_required
def set_boot_order(name):
    d = request.json or {}
    ids = [i for i in d.get("order", []) if i]
    if len(ids) != len(set(ids)):
        return jsonify({"error": _("A boot device can only be selected once")}), 400
    root = _dom_xml(name, inactive=True)
    devices = _boot_devices(root)
    for i in ids:
        if i not in devices:
            return jsonify({"error": _("Boot device '%(name)s' not found", name=i)}), 400
    os_el = root.find("os")
    # libvirt rejects per-device boot order next to <os><boot dev>, so clear both
    for b in os_el.findall("boot"):
        os_el.remove(b)
    for dev in devices.values():
        for b in dev["node"].findall("boot"):
            dev["node"].remove(b)
    if ids:
        for n, i in enumerate(ids, 1):
            ET.SubElement(devices[i]["node"], "boot", order=str(n))
    else:
        for t in ("hd", "cdrom"):
            ET.SubElement(os_el, "boot", dev=t)
    menu = os_el.find("bootmenu")
    if d.get("bootmenu"):
        if menu is None:
            menu = ET.SubElement(os_el, "bootmenu")
        menu.set("enable", "yes")
    elif menu is not None:
        os_el.remove(menu)
    return _result(*_define(root))


# --- USB / PCI passthrough ---

@kvm_bp.route("/api/host/usb")
@login_required
def host_usb():
    out, _x,_x_ = _run(["lsusb"])
    devices = []
    for line in out.splitlines():
        m = re.match(r"Bus (\d+) Device (\d+): ID ([0-9a-f]{4}):([0-9a-f]{4})\s*(.*)", line)
        if m:
            devices.append({"bus": int(m.group(1)), "device": int(m.group(2)),
                            "vendor": m.group(3), "product": m.group(4),
                            "description": line})
    return jsonify(devices)


@kvm_bp.route("/api/host/pci")
@login_required
def host_pci():
    out, _x,_x_ = _run(["lspci", "-D"])
    devices = []
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]{4}):([0-9a-f]{2}):([0-9a-f]{2})\.([0-7])\s+(.*)", line)
        if m:
            devices.append({"address": line.split()[0], "description": line})
    return jsonify(devices)


def _attach_hostdev(name, xml, attach=True):
    tmp = _write_xml(xml, prefix="hostdev")
    try:
        args = ["attach-device" if attach else "detach-device", name, tmp] + _live_flags(name)
        return _virsh(*args)
    finally:
        os.unlink(tmp)


@kvm_bp.route("/api/vms/<name>/usb", methods=["POST"])
@login_required
def add_usb(name):
    d = request.json or {}
    if d.get("byaddress"):
        src = f"<address bus='{int(d['bus'])}' device='{int(d['device'])}'/>"
    else:
        vendor = re.sub(r"[^0-9a-fA-F]", "", d.get("vendor", ""))
        product = re.sub(r"[^0-9a-fA-F]", "", d.get("product", ""))
        if not vendor or not product:
            return jsonify({"error": _("vendor and product required")}), 400
        src = f"<vendor id='0x{vendor}'/><product id='0x{product}'/>"
    xml = f"<hostdev mode='subsystem' type='usb' managed='yes'><source>{src}</source></hostdev>"
    return _result(*_attach_hostdev(name, xml))


@kvm_bp.route("/api/vms/<name>/pci", methods=["POST"])
@login_required
def add_pci(name):
    addr = (request.json or {}).get("address", "")
    m = re.match(r"^([0-9a-f]{4}):([0-9a-f]{2}):([0-9a-f]{2})\.([0-7])$", addr)
    if not m:
        return jsonify({"error": _("Invalid PCI address")}), 400
    dom, bus, slot, fn = m.groups()
    _virsh("nodedev-detach", f"pci_{dom}_{bus}_{slot}_{fn}")
    xml = (f"<hostdev mode='subsystem' type='pci' managed='yes'><source>"
           f"<address domain='0x{dom}' bus='0x{bus}' slot='0x{slot}' function='0x{fn}'/>"
           f"</source></hostdev>")
    return _result(*_attach_hostdev(name, xml))


@kvm_bp.route("/api/vms/<name>/hostdevs/<int:index>", methods=["DELETE"])
@login_required
def remove_hostdev(name, index):
    root = _dom_xml(name)
    hostdevs = root.findall("devices/hostdev")
    if index >= len(hostdevs):
        return jsonify({"error": _("Device not found")}), 404
    hd = hostdevs[index]
    # Drop guest-side address so detach matches on the host source only
    for a in hd.findall("address"):
        hd.remove(a)
    for a in hd.findall("alias"):
        hd.remove(a)
    return _result(*_attach_hostdev(name, ET.tostring(hd, encoding="unicode"), attach=False))


# --- Filesystem passthrough ---

@kvm_bp.route("/api/vms/<name>/filesystems", methods=["POST"])
@login_required
def add_filesystem(name):
    d = request.json or {}
    uri = _uri()
    src, tgt = d.get("source", "").strip(), d.get("target", "").strip()
    if not src or not tgt:
        return jsonify({"error": _("source and target required")}), 400
    if uri == _LXC_URI and tgt == "/":
        return jsonify({"error": _("Cannot use / as mount point")}), 400
    if uri == _QEMU_URI and d.get("driver") == "virtiofs":
        out, err, rc = _virt_xml(name, "--edit", "--memorybacking",
                                 "access.mode=shared,source.type=memfd")
        if rc != 0:
            return _result(out, err, rc)
        opts = f"driver.type=virtiofs,source.dir={src},target.dir={tgt}"
    else:
        opts = f"source.dir={src},target.dir={tgt}"
    return _result(*_virt_xml(name, "--add-device", "--filesystem", opts, uri=uri))


@kvm_bp.route("/api/vms/<name>/filesystems/remove", methods=["POST"])
@login_required
def remove_filesystem(name):
    d = request.json or {}
    src, tgt = d.get("source", ""), d.get("target", "")
    if tgt == "/":
        return jsonify({"error": _("Cannot remove /")}), 400
    return _result(*_virt_xml(name, "--remove-device", "--filesystem",
                              f"source.dir={src},target.dir={tgt}", uri=_uri()))


# --- Graphics / web console ---

@kvm_bp.route("/api/vms/<name>/graphics", methods=["POST"])
@login_required
def add_graphics(name):
    gtype = (request.json or {}).get("type", "vnc")
    if gtype not in ("vnc", "spice"):
        return jsonify({"error": _("type must be vnc or spice")}), 400
    # libvirt defines a second display of a type but then refuses to start the VM
    try:
        if gtype in _graphics_ports(_dom_xml(name, inactive=True)):
            return jsonify({"error": _("This VM already has a %(name)s display", name=gtype.upper())}), 400
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 404
    # Graphics first: libvirt refuses a spicevmc channel without spice graphics
    out, err, rc = _virt_xml(name, "--add-device", "--graphics", f"{gtype},listen={DISPLAY_LISTEN}")
    if rc == 0 and gtype == "spice":
        out, err, rc = _virt_xml(name, "--add-device", "--channel", "spicevmc")
        if rc != 0:
            _virt_xml(name, "--remove-device", "--graphics", "spice")
    return _result(out, err, rc)


@kvm_bp.route("/api/vms/<name>/graphics/<gtype>", methods=["DELETE"])
@login_required
def remove_graphics(name, gtype):
    if gtype not in ("vnc", "spice"):
        return jsonify({"error": _("type must be vnc or spice")}), 400
    _stop_console(name)
    # The spice channels first, for the same reason
    if gtype == "spice":
        _virt_xml(name, "--remove-device", "--redirdev", "usb,type=spicevmc")
        _virt_xml(name, "--remove-device", "--channel", "spicevmc")
    return _result(*_virt_xml(name, "--remove-device", "--graphics", gtype))


# The consoles come through ThothNAS itself, behind its login: noVNC and
# spice-html5 are served from here, and their WebSocket is relayed to the
# VM's display. No port of their own is opened to the network.
NOVNC_DIR = "/usr/share/novnc"
SPICE_DIR = "/usr/share/spice-html5"
CONSOLE_TYPES = ("vnc", "spice")
CONSOLE_POLL = 2          # seconds between looks at a quiet console
CONSOLE_RECHECK = 30      # seconds between checks that its login still may use it
_relays = {}              # VM name -> {(websocket, socket)} open now
_last_input = {}          # VM name -> time.monotonic() of the last keyboard or mouse use in its consoles
_relays_lock = threading.Lock()
MAX_CONSOLE_IDLE = 1440   # minutes
SPICE_INPUTS = 3          # SPICE_CHANNEL_INPUTS: keyboard and mouse


def _console_idle() -> int:
    """Minutes without keyboard or mouse use before a console closes; 0 never."""
    try:
        return min(max(int(svc.settings(PREFIX, DEFAULTS)["consoleidle"]), 0), MAX_CONSOLE_IDLE)
    except ValueError:
        return 0


def _input_detector(gtype):
    """A function telling whether a message from the console page is keyboard
    or mouse use. Pages send more than that: noVNC keeps asking for screen
    updates, SPICE has a channel each for the screen, cursor and the rest."""
    if gtype == "vnc":
        # RFB KeyEvent (4), PointerEvent (5), QEMU's extended key event (255, 0).
        # noVNC sends each message whole, so one starts a WebSocket message.
        return lambda m: m[:1] in (b"\x04", b"\x05") or m[:2] == b"\xff\x00"
    state = {"first": True, "inputs": False}

    def spice(m):
        # The first message is the link: "REDQ", 12 bytes of header, the
        # connection id, then the channel type. All the inputs channel
        # carries after that is keys and the mouse.
        if state["first"]:
            state["first"] = False
            state["inputs"] = m[:4] == b"REDQ" and len(m) > 20 and m[20] == SPICE_INPUTS
            return False
        return state["inputs"]
    return spice


def _display_address(root, gtype):
    """(host, port) of a running VM's VNC or SPICE display, or None."""
    for g in root.findall("devices/graphics"):
        if g.get("type") != gtype:
            continue
        try:
            port = int(g.get("port", "-1"))
        except ValueError:
            return None
        if port <= 0:
            return None
        listen = g.get("listen") or next((x.get("address") for x in g.findall("listen") if x.get("address")), "")
        return {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(listen, listen), port
    return None


def _relay(name, gtype, ws, sock, allowed):
    """Pass the browser's WebSocket messages to the display and back, until
    either side closes, the VM stops (QEMU closes the display), ThothNAS
    stops or deletes the VM, allowed() turns false, or none of the VM's
    consoles has had keyboard or mouse use for the idle time set."""
    def from_vm():
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                ws.send(data)
        except (OSError, simple_websocket.ConnectionClosed):
            pass
        finally:
            _close_ws(ws)

    entry, is_input = (ws, sock), _input_detector(gtype)
    with _relays_lock:
        if name not in _relays:
            _last_input[name] = time.monotonic()   # opening it counts as use
        _relays.setdefault(name, set()).add(entry)
    reader = threading.Thread(target=from_vm, name=f"console-{name}", daemon=True)
    reader.start()
    checked, idle = time.monotonic(), _console_idle()
    try:
        while True:
            data = ws.receive(timeout=CONSOLE_POLL)
            if data is not None:
                data = data.encode() if isinstance(data, str) else data
                if is_input(data):
                    _last_input[name] = time.monotonic()
                sock.sendall(data)
            elif not ws.connected:
                break
            now = time.monotonic()
            if idle and now - _last_input.get(name, now) >= idle * 60:
                logger.info(f"Closed the console of {name}: no keyboard or mouse use for {idle} minutes")
                break
            if now - checked >= CONSOLE_RECHECK:
                checked, idle = now, _console_idle()
                if not allowed():
                    logger.info(f"Closed the console of {name}: its login ended")
                    break
    except (OSError, simple_websocket.ConnectionClosed):
        pass
    finally:
        with _relays_lock:
            open_now = _relays.get(name, set())
            open_now.discard(entry)
            if not open_now:
                _relays.pop(name, None)
                _last_input.pop(name, None)
        _close_relay(ws, sock)
        reader.join(5)


def _close_ws(ws):
    try:
        ws.close()
    except (OSError, simple_websocket.ConnectionClosed):
        pass


def _close_relay(ws, sock):
    _close_ws(ws)
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def _stop_console(name):
    """Close the VM's open consoles (it's being turned off or deleted)."""
    with _relays_lock:
        open_now = list(_relays.pop(name, ()))
    for ws, sock in open_now:
        _close_relay(ws, sock)


def end_old_console_bridges():
    """Older versions ran websockify on ports 8081+ for each console; at
    startup, end any still running and forget them."""
    for track in glob.glob(os.path.join(WS_RUN_DIR, "ws-*")):
        try:
            with open(track) as f:
                pid = int(f.read().split()[0])
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if b"websockify" in f.read():
                    os.kill(pid, 15)
        except (OSError, ValueError, IndexError):
            pass
    shutil.rmtree(WS_RUN_DIR, ignore_errors=True)


def _socket_path(name, gtype):
    # url_for gives a WebSocket rule's whole ws:// address; the pages want the path
    return urlsplit(url_for("kvm.console_socket", name=name, gtype=gtype)).path


def _console_url(name, gtype):
    if gtype == "vnc":
        ws = _socket_path(name, gtype)
        # noVNC's own page; host left out, so it connects to the address it came from
        query = urlencode({"autoconnect": "1", "resize": "remote", "reconnect": "0", "host": "",
                           "path": ws})
        return url_for("kvm.novnc_file", path="vnc.html") + "?" + query
    return url_for("kvm.spice_page", name=name)


@kvm_bp.route("/api/vms/<name>/console", methods=["POST"])
@login_required
@admin_required
def start_console(name):
    gtype = (request.json or {}).get("type", "vnc")
    if gtype not in CONSOLE_TYPES:
        return jsonify({"error": _("type must be vnc or spice")}), 400
    try:
        addr = _display_address(_dom_xml(name), gtype)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 404
    if not addr:
        return jsonify({"error": _("VM has no active %(name)s display (is it running?)", name=gtype)}), 400
    web = NOVNC_DIR if gtype == "vnc" else SPICE_DIR
    if not os.path.isdir(web):
        pkg = "novnc" if gtype == "vnc" else "spice-html5"
        return jsonify({"error": _("%(path)s not found - install the %(package)s package", path=web, package=pkg)}), 500
    return jsonify({"ok": True, "url": _console_url(name, gtype)})


@kvm_bp.route("/api/vms/<name>/console", methods=["DELETE"])
@login_required
@admin_required
def stop_console(name):
    _stop_console(name)
    return jsonify({"ok": True})


@kvm_bp.route("/console/<name>/<gtype>/ws", websocket=True)
@login_required
@admin_required
def console_socket(name, gtype):
    """The console's WebSocket, relayed to the VM's display. Werkzeug routes
    only WebSockets here (websocket=True)."""
    if gtype not in CONSOLE_TYPES:
        return jsonify({"error": _("type must be vnc or spice")}), 404
    if not websocket_from_here():
        logger.warning(f"Refused a console WebSocket for {name} from another site ({request.headers.get('Origin')})")
        return jsonify({"error": _("this request came from another website, so it was refused")}), 403
    try:
        addr = _display_address(_dom_xml(name), gtype)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 404
    if not addr:
        return jsonify({"error": _("VM has no active %(name)s display (is it running?)", name=gtype)}), 400
    try:
        sock = socket.create_connection(addr, timeout=10)
    except OSError as e:
        return jsonify({"error": _("Can't reach the VM's display: %(error)s", error=e)}), 502
    sock.settimeout(None)
    try:
        # spice-html5 asks for "binary", noVNC for nothing. Pings keep a still
        # screen from looking idle to proxies on the way.
        ws = simple_websocket.Server(request.environ, subprotocols=["binary"], receive_bytes=65536,
                                     ping_interval=30)
    except Exception:
        sock.close()
        raise
    user, sid = session.get("username"), session.get("sid")
    _relay(name, gtype, ws, sock, lambda: still_signed_in(user, sid))
    return svc.TakenOver()


@kvm_bp.route("/api/consoles")
@login_required
@admin_required
def console_settings_state():
    return jsonify({"idle": _console_idle()})


@kvm_bp.route("/api/consoles", methods=["PUT"])
@login_required
@admin_required
def console_settings():
    raw = str((request.get_json(silent=True) or {}).get("idle", "")).strip()
    idle = int(raw) if re.fullmatch(r"\d{1,5}", raw) else -1
    if not 0 <= idle <= MAX_CONSOLE_IDLE:
        return jsonify({"error": _("The idle time must be a whole number of minutes from 0 to %(max)s.",
                                   max=MAX_CONSOLE_IDLE)}), 400
    svc.save_settings(PREFIX, {"consoleidle": str(idle)})
    return jsonify({"ok": True})


@kvm_bp.route("/console/<name>/spice")
@login_required
@admin_required
def spice_page(name):
    return render_template("kvm/spice.html", name=name,
                           ws=_socket_path(name, "spice"))


@kvm_bp.route("/novnc/<path:path>")
@login_required
@admin_required
def novnc_file(path):
    return send_from_directory(NOVNC_DIR, path)


@kvm_bp.route("/spice-html5/<path:path>")
@login_required
@admin_required
def spice_file(path):
    return send_from_directory(SPICE_DIR, path)


# --- Console thumbnails ---

THUMB_WIDTH = 240
THUMB_MAX_AGE = 30
_thumbs = {}   # name -> (taken, png bytes)
_thumb_lock = threading.Lock()


def _png(width, height, rows) -> bytes:
    """Encode 8-bit RGB rows as a PNG; Debian has no image library by default."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    raw = b"".join(b"\x00" + r for r in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def _ppm_thumbnail(data, width=THUMB_WIDTH) -> bytes:
    """Scale a binary PPM (what QEMU's screendump writes) down to `width`
    pixels wide, nearest-neighbor, and return it as a PNG."""
    m = re.match(rb"P6\s+(?:#[^\n]*\n\s*)*(\d+)\s+(\d+)\s+(\d+)\s", data)
    if not m or int(m.group(3)) != 255:
        raise ValueError(_("unexpected screenshot format"))
    w, h = int(m.group(1)), int(m.group(2))
    pixels = memoryview(data)[m.end():]
    if not w or not h or len(pixels) < w * h * 3:
        raise ValueError(_("truncated screenshot"))
    tw = min(width, w)
    th = max(1, h * tw // w)
    cols = [x * w // tw * 3 for x in range(tw)]
    rows = []
    for y in range(th):
        row = pixels[y * h // th * w * 3:][:w * 3]
        rows.append(b"".join(row[c:c + 3] for c in cols))
    return _png(tw, th, rows)


def _screenshot(name) -> bytes:
    fd, path = tempfile.mkstemp(prefix="thothnas-shot-")
    os.close(fd)
    try:
        _x, err, rc = _virsh("screenshot", name, path, timeout=20)
        if rc != 0:
            raise RuntimeError(err or "screenshot failed")
        with open(path, "rb") as f:
            data = f.read()
    finally:
        os.unlink(path)
    # Some QEMU/libvirt versions already hand back a PNG
    return data if data.startswith(b"\x89PNG") else _ppm_thumbnail(data)


@kvm_bp.route("/api/vms/<name>/thumbnail")
@login_required
def vm_thumbnail(name):
    """A small picture of a running VM's screen, at most THUMB_MAX_AGE old.
    One lock for all VMs, so a page full of thumbnails takes them in turn
    instead of starting a virsh per VM at once. No picture (a VM without a
    display, say) is an empty 204 rather than an error, since the page asks
    again every 30 seconds and it shouldn't fill the error log."""
    with _thumb_lock:
        cached = _thumbs.get(name)
        if not cached or time.time() - cached[0] > THUMB_MAX_AGE:
            try:
                cached = (time.time(), _screenshot(name))
            except (RuntimeError, ValueError) as e:
                _thumbs.pop(name, None)
                logger.debug(f"No thumbnail of {name}: {e}")
                return Response(status=204)
            _thumbs[name] = cached
    return Response(cached[1], mimetype="image/png", headers={"Cache-Control": "no-store"})


# --- Snapshots ---

def _snapshot_list(name, topological=False):
    args = ["snapshot-list", name] + (["--topological"] if topological else [])
    out, _x, rc = _virsh(*args)
    if rc != 0:
        return []
    snaps = []
    for line in out.splitlines()[2:]:
        m = re.match(r"^\s*(.+?)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4})\s+(\S+)", line)
        if m:
            snaps.append({"name": m.group(1), "created": m.group(2), "state": m.group(3)})
    return snaps


def _firmware_to_qcow2(path):
    """qcow2 copy of a raw firmware image, refreshed when the packaged original changes."""
    fw_dir = "/var/lib/libvirt/qemu/firmware-qcow2"
    os.makedirs(fw_dir, exist_ok=True)
    target = os.path.join(fw_dir, re.sub(r"\.(fd|raw|bin)$", "", os.path.basename(path), flags=re.I) + ".qcow2")
    src_mtime = os.path.getmtime(path)
    if not os.path.exists(target) or os.path.getmtime(target) != src_mtime:
        tmp = target + ".tmp"
        _x, err, rc = _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", path, tmp])
        if rc != 0:
            raise RuntimeError(f"Unable to convert UEFI firmware to qcow2: {err}")
        os.chmod(tmp, 0o644)
        os.utime(tmp, (src_mtime, src_mtime))
        os.replace(tmp, target)
    return target


def _convert_nvram_qcow2(name):
    """libvirt refuses internal snapshots of pflash (UEFI) VMs unless loader and NVRAM are
    qcow2, but the OVMF/AAVMF packages ship raw images. Switch a powered-off VM to qcow2 copies.
    Returns True if the domain was changed."""
    root = _dom_xml(name, inactive=True)
    os_el = root.find("os")
    loader = os_el.find("loader") if os_el is not None else None
    if loader is None or loader.get("type") != "pflash":
        return False
    nvram = os_el.find("nvram")
    if loader.get("format") == "qcow2" and (nvram is None or nvram.get("format") == "qcow2"):
        return False
    loader_path = (loader.text or "").strip()
    if not loader_path or not os.path.exists(loader_path):
        raise RuntimeError(f"Unable to convert the UEFI firmware of VM '{name}': firmware image not found")
    if _is_active(name):
        raise RuntimeError(f"Snapshots of UEFI VMs need the firmware and NVRAM in qcow2 format. Power off "
                           f"VM '{name}' and create the snapshot again to convert it automatically. "
                           f"This is only needed once.")
    loader_q = loader_path if loader.get("format") == "qcow2" else _firmware_to_qcow2(loader_path)
    if nvram is None:
        nvram = ET.SubElement(os_el, "nvram")
        nvram.text = f"/var/lib/libvirt/qemu/nvram/{name}_VARS.fd"
    nvram_old = (nvram.text or "").strip()
    template = (nvram.get("template") or "").strip()
    if not template:
        guess = loader_path.replace("CODE", "VARS")
        if guess != loader_path and os.path.exists(guess):
            template = guess
    template_q = ""
    if nvram.get("templateFormat") == "qcow2":
        template_q = template
    elif template and os.path.exists(template):
        template_q = _firmware_to_qcow2(template)
    nvram_new = ""
    if nvram_old:
        nvram_new = re.sub(r"\.(fd|raw|bin)$", "", nvram_old, flags=re.I) + ".qcow2"
        if os.path.exists(nvram_old):
            tmp = nvram_new + ".tmp"
            _x, err, rc = _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", nvram_old, tmp])
            if rc != 0:
                raise RuntimeError(f"Unable to convert NVRAM to qcow2: {err}")
            st = os.stat(nvram_old)
            os.chmod(tmp, st.st_mode & 0o777)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, nvram_new)
    fw = os_el.find("firmware")
    type_el = os_el.find("type")
    # secure='yes' means the firmware needs SMM, which only q35 has. ARM firmware
    # does Secure Boot without it, and libvirt refuses the flag on the virt machine.
    q35 = type_el is not None and "q35" in (type_el.get("machine") or "")
    if fw is not None:
        for feat in fw.findall("feature"):
            if q35 and feat.get("name") == "secure-boot" and feat.get("enabled") == "yes":
                loader.set("secure", "yes")
        os_el.remove(fw)
    os_el.attrib.pop("firmware", None)
    loader.set("readonly", "yes")
    loader.set("format", "qcow2")
    loader.text = loader_q
    if nvram_new:
        nvram.text = nvram_new
        nvram.set("format", "qcow2")
        if template_q:
            nvram.set("template", template_q)
            nvram.set("templateFormat", "qcow2")
        else:
            nvram.attrib.pop("template", None)
            nvram.attrib.pop("templateFormat", None)
    _x, err, rc = _define(root)
    if rc != 0:
        if nvram_new and os.path.exists(nvram_old) and os.path.exists(nvram_new):
            os.unlink(nvram_new)
        raise RuntimeError(err)
    if nvram_new and os.path.exists(nvram_old) and not _snapshot_list(name):
        os.unlink(nvram_old)
    return True


@kvm_bp.route("/api/vms/<name>/snapshots")
@login_required
def vm_snapshots(name):
    return jsonify(_snapshot_list(name))


@kvm_bp.route("/api/vms/<name>/snapshots", methods=["POST"])
@login_required
def create_snapshot(name):
    d = request.json or {}
    snap_name = (d.get("name") or "").strip()
    try:
        _convert_nvram_qcow2(name)
    except RuntimeError as e:
        return jsonify({"ok": False, "stderr": str(e)})
    args = ["snapshot-create-as", name]
    if snap_name:
        args += ["--name", snap_name]
    if d.get("description"):
        args += ["--description", d["description"]]
    out, err, rc = _virsh(*args, timeout=600)
    if rc != 0 and "non-migratable" in err.lower():
        err = (f"VM '{name}' cannot be snapshotted while running because its CPU exposes "
               f"non-migratable features (host-passthrough with migratable=off). Power off the VM, "
               f"or enable CPU migratable in the Overview tab.\n\n{err}")
    return _result(out, err, rc)


@kvm_bp.route("/api/vms/<name>/snapshots", methods=["DELETE"])
@login_required
def delete_all_snapshots(name):
    errors = []
    # topological order lists parents first; delete children first
    for snap in reversed(_snapshot_list(name, topological=True)):
        _x, err, rc = _virsh("snapshot-delete", name, snap["name"], timeout=600)
        if rc != 0:
            errors.append(f"{snap['name']}: {err}")
    return jsonify({"ok": not errors, "stderr": "\n".join(errors)})


@kvm_bp.route("/api/vms/<name>/snapshots/<snap>", methods=["DELETE"])
@login_required
def delete_snapshot(name, snap):
    return _result(*_virsh("snapshot-delete", name, snap, timeout=600))


@kvm_bp.route("/api/vms/<name>/snapshots/<snap>/revert", methods=["POST"])
@login_required
def revert_snapshot(name, snap):
    return _result(*_virsh("snapshot-revert", name, snap, timeout=600))


# --- Move / backup now ---

@kvm_bp.route("/api/vms/<name>/move", methods=["POST"])
@login_required
def move_vm(name):
    d = request.json or {}
    if not d.get("pool"):
        return jsonify({"error": _("pool required")}), 400
    cmd = [os.path.join(BIN_DIR, "tn-move-vm"), "-v", name, "-d", d["pool"]]
    if d.get("poweroff"):
        cmd.append("--force-off")
    return task_response(start_command(f"Move {name} → {d['pool']}", cmd))


def _backup_cmd(vm, path, keep=0, incremental=False, full_interval=0, compression=False,
                poweroff=False, samefmt=False, email=None):
    cmd = [os.path.join(BIN_DIR, "tn-backup-vm"), "-v", vm, "-d", path]
    if keep and int(keep) > 0:
        cmd += ["-k", str(int(keep))]
    if incremental:
        cmd.append("-i")
        if full_interval and int(full_interval) > 0:
            cmd += ["-F", str(int(full_interval))]
    if compression:
        cmd.append("-c")
    if poweroff:
        cmd.append("-p")
    if samefmt:
        cmd.append("-s")
    if email in ("always", "onerror"):
        cmd += ["-e", email]
    return cmd


def backup_job_cmd(job):
    """Command line for a kvm_backups row (used by the UI and by jobrunner.py)."""
    return _backup_cmd(job["vm_name"], job["backup_path"], job.get("keep_count") or 0,
                       job.get("incremental"), job.get("full_interval"), job.get("compress"),
                       job.get("poweroff"), job.get("samefmt"), job.get("email"))


@kvm_bp.route("/api/vms/<name>/backup", methods=["POST"])
@login_required
def backup_vm_now(name):
    d = request.json or {}
    path = d.get("path", "").strip()
    if not path:
        return jsonify({"error": _("path required")}), 400
    cmd = _backup_cmd(name, path, 0, d.get("incremental"), d.get("full_interval"),
                      d.get("compression"))
    return task_response(start_command(f"Backup {name}", cmd))


# --- Networks ---

def _net_details(name):
    out, _x, rc = _virsh("net-dumpxml", name)
    det = {"forward": "isolated", "ip": "", "netmask": "", "dhcp": "", "dev": "", "mac": ""}
    if rc != 0:
        return det
    try:
        root = ET.fromstring(out)
    except ET.ParseError:
        return det
    fwd = root.find("forward")
    if fwd is not None:
        det["forward"] = fwd.get("mode", "nat")
        iface = fwd.find("interface")
        if iface is not None:
            det["dev"] = iface.get("dev", "")
    br = root.find("bridge")
    if br is not None and not det["dev"]:
        det["dev"] = br.get("name", "")
    ip = root.find("ip")
    if ip is not None:
        det["ip"] = ip.get("address", "")
        det["netmask"] = ip.get("netmask") or ip.get("prefix", "")
        rng = ip.find("dhcp/range")
        if rng is not None:
            det["dhcp"] = f"{rng.get('start')} - {rng.get('end')}"
    mac = root.find("mac")
    if mac is not None:
        det["mac"] = mac.get("address", "")
    return det


@kvm_bp.route("/api/networks")
@login_required
def list_networks():
    out, _x, rc = _virsh("net-list", "--all", "--name")
    if rc != 0:
        return jsonify([])
    result = []
    for net in [n.strip() for n in out.splitlines() if n.strip()]:
        info = _kv(_virsh("net-info", net)[0])
        info.update(_net_details(net))
        result.append(info)
    return jsonify(result)


@kvm_bp.route("/api/networks", methods=["POST"])
@login_required
def create_network():
    d = request.json or {}
    name = d.get("name", "").strip()
    if not name:
        return jsonify({"error": _("name required")}), 400
    ntype = d.get("type", "nat")

    if ntype == "bridge":
        bridge = d.get("bridge", "").strip()
        if not bridge:
            return jsonify({"error": _("host bridge required")}), 400
        xml = f"<network><name>{_esc(name)}</name><forward mode='bridge'/><bridge name={_qa(bridge)}/></network>"
    elif ntype == "macvtap":
        dev = d.get("dev", "").strip()
        mode = d.get("mode", "bridge")
        if not dev or mode not in ("bridge", "vepa", "private", "passthrough"):
            return jsonify({"error": _("host interface and valid mode required")}), 400
        xml = (f"<network><name>{_esc(name)}</name><forward mode={_qa(mode)}>"
               f"<interface dev={_qa(dev)}/></forward></network>")
    else:
        gateway = d.get("gateway", "192.168.100.1")
        netmask = d.get("netmask", "255.255.255.0")
        xml = f"<network>\n  <name>{_esc(name)}</name>\n"
        if ntype in ("nat", "route"):
            xml += f"  <forward mode='{ntype}'/>\n"
        if d.get("mac"):
            xml += f"  <mac address={_qa(d['mac'])}/>\n"
        xml += f"  <ip address={_qa(gateway)} netmask={_qa(netmask)}>"
        if d.get("dhcp", True) and d.get("dhcp_start") and d.get("dhcp_end"):
            xml += (f"\n    <dhcp>\n      <range start={_qa(d['dhcp_start'])} end={_qa(d['dhcp_end'])}/>\n"
                    f"    </dhcp>")
        xml += "\n  </ip>\n</network>"

    out, err, rc = _define(xml, kind="net-define")
    if rc == 0:
        _virsh("net-autostart", name)
        o2, e2, rc2 = _virsh("net-start", name)
        if rc2 != 0:
            err = e2
    return _result(out, err, rc)


@kvm_bp.route("/api/networks/<name>/xml")
@login_required
def network_xml(name):
    out, err, rc = _virsh("net-dumpxml", name, "--inactive")
    if rc != 0:
        return jsonify({"error": err}), 404
    return jsonify({"xml": out})


@kvm_bp.route("/api/networks/<name>/xml", methods=["PUT"])
@login_required
def set_network_xml(name):
    xml = (request.json or {}).get("xml", "")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        return jsonify({"error": _("Invalid XML: %(error)s", error=e)}), 400
    if (root.findtext("name") or "") != name:
        return jsonify({"error": _("The <name> element must not be changed")}), 400
    out, err, rc = _define(xml, kind="net-define")
    if rc == 0 and (request.json or {}).get("restart"):
        _virsh("net-destroy", name)
        o2, e2, rc2 = _virsh("net-start", name)
        if rc2 != 0:
            return _result(o2, e2, rc2)
    return _result(out, err, rc)


@kvm_bp.route("/api/networks/<name>/command", methods=["POST"])
@login_required
def network_command(name):
    cmd = (request.json or {}).get("command")
    valid = {
        "start":       ["net-start", name],
        "destroy":     ["net-destroy", name],
        "autostart":   ["net-autostart", name],
        "noautostart": ["net-autostart", name, "--disable"],
        "undefine":    ["net-undefine", name],
    }
    if cmd not in valid:
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    out, err, rc = _virsh(*valid[cmd])
    if cmd == "undefine" and rc == 0:
        _sync_dropins_quietly()
    return _result(out, err, rc)


@kvm_bp.route("/api/networks/<name>", methods=["DELETE"])
@login_required
def delete_network(name):
    _virsh("net-destroy", name)
    return _result(*_virsh("net-undefine", name))


@kvm_bp.route("/api/host/bridges")
@login_required
def host_bridges():
    out, _x, rc = _run(["ip", "-j", "link", "show", "type", "bridge"])
    try:
        return jsonify(sorted(l["ifname"] for l in json.loads(out or "[]")))
    except Exception:
        return jsonify([])


@kvm_bp.route("/api/host/nics")
@login_required
def host_nics():
    out, _x,_x_ = _run(["ip", "-j", "link", "show"])
    skip = re.compile(r"^(lo|virbr|vnet|veth|docker|br-|tap|macvtap|wg)")
    try:
        return jsonify(sorted(l["ifname"] for l in json.loads(out or "[]") if not skip.match(l["ifname"])))
    except Exception:
        return jsonify([])


# --- Storage Pools ---

@kvm_bp.route("/api/pools")
@login_required
def list_pools():
    out, _x, rc = _virsh("pool-list", "--all", "--name")
    if rc != 0:
        return jsonify([])
    result = []
    for pool in [p.strip() for p in out.splitlines() if p.strip()]:
        info = {"name": pool}
        info.update(_kv(_virsh("pool-info", pool)[0]))
        info["Target Path"] = _pool_path(pool) or ""
        info["type"] = _pool_type(pool) or ""
        result.append(info)
    return jsonify(result)


@kvm_bp.route("/api/pools", methods=["POST"])
@login_required
def create_pool():
    d = request.json or {}
    name = d.get("name", "").strip()
    pool_type = d.get("type", "dir")
    path = d.get("path", "").strip()
    if not name:
        return jsonify({"error": _("name required")}), 400
    if pool_type not in ("dir", "zfs", "logical", "netfs", "fs", "disk", "iscsi"):
        return jsonify({"error": _("Unknown pool type %(name)s", name=pool_type)}), 400

    xml = f"<pool type='{pool_type}'>\n  <name>{_esc(name)}</name>\n"

    if pool_type == "dir":
        if not path:
            return jsonify({"error": _("path required for dir pool")}), 400
        xml += f"  <target><path>{_esc(path)}</path></target>\n"

    elif pool_type == "zfs":
        zpool = d.get("zpool", "").strip()
        if not zpool:
            return jsonify({"error": _("zpool name required")}), 400
        xml += f"  <source><name>{_esc(zpool)}</name></source>\n"
        if path:
            xml += f"  <target><path>{_esc(path)}</path></target>\n"

    elif pool_type == "logical":
        vg = d.get("vg", "").strip()
        if not vg:
            return jsonify({"error": _("volume group name required")}), 400
        xml += f"  <source><name>{_esc(vg)}</name></source>\n"

    elif pool_type == "netfs":
        host = d.get("host", "").strip()
        source = d.get("source", "").strip()
        if not host or not source or not path:
            return jsonify({"error": _("host, source, and path required for netfs pool")}), 400
        xml += (f"  <source><host name={_qa(host)}/><dir path={_qa(source)}/>"
                f"<format type='auto'/></source>\n")
        xml += f"  <target><path>{_esc(path)}</path></target>\n"

    elif pool_type == "iscsi":
        host = d.get("host", "").strip()
        source = d.get("source", "").strip()
        if not host or not source:
            return jsonify({"error": _("host and target IQN required for iscsi pool")}), 400
        xml += f"  <source><host name={_qa(host)}/><device path={_qa(source)}/></source>\n"
        xml += "  <target><path>/dev/disk/by-path</path></target>\n"

    else:  # fs, disk
        source = d.get("source", "").strip()
        if not source:
            return jsonify({"error": _("source device required")}), 400
        xml += f"  <source><device path={_qa(source)}/></source>\n"
        if path:
            xml += f"  <target><path>{_esc(path)}</path></target>\n"

    xml += "</pool>"

    if pool_type in ("dir", "netfs", "fs") and path:
        try:
            os.makedirs(path, exist_ok=True)
        except Exception as e:
            logger.warning(f"Could not create the folder of storage pool {name}: {e}")

    out, err, rc = _define(xml, kind="pool-define")
    if rc == 0:
        _virsh("pool-build", name)
        _virsh("pool-start", name)
        _virsh("pool-autostart", name)
        _sync_dropins_quietly()
    return _result(out, err, rc)


@kvm_bp.route("/api/pools/<name>/command", methods=["POST"])
@login_required
def pool_command(name):
    cmd = (request.json or {}).get("command")
    valid = {
        "start":       ["pool-start", name],
        "stop":        ["pool-destroy", name],
        "refresh":     ["pool-refresh", name],
        "autostart":   ["pool-autostart", name],
        "noautostart": ["pool-autostart", name, "--disable"],
        "undefine":    ["pool-undefine", name],
        "delete":      ["pool-delete", name],
    }
    if cmd not in valid:
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    if cmd == "delete":
        # Deleting what's already gone is done: libvirt fails on a missing folder,
        # volume group or dataset, which would leave the pool impossible to remove.
        xml, _e, rc = _virsh("pool-dumpxml", name)
        if rc == 0 and _pool_storage_gone(xml):
            return jsonify({"ok": True, "stdout": "", "stderr": ""})
    return _result(*_virsh(*valid[cmd]))


def _pool_storage_gone(xml) -> bool:
    """Whether a pool's own storage no longer exists. Only a definite no counts:
    a check that can't run (no lvm or zfs tools, bad XML) says it's there."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return False
    kind = root.get("type")
    if kind in ("dir", "fs", "netfs"):
        path = root.findtext("target/path")
        return bool(path) and path.startswith("/") and not os.path.lexists(path)
    source = root.findtext("source/name") or ""
    if not source or source.startswith("-"):
        return False
    if kind == "logical" and shutil.which("vgs"):
        _o, err, rc = _run(["vgs", "--noheadings", "-o", "vg_name", source])
        return rc != 0 and "not found" in err.lower()
    if kind == "zfs" and shutil.which("zfs"):
        _o, err, rc = _run(["zfs", "list", "-H", "-o", "name", source])
        return rc != 0 and "does not exist" in err.lower()
    return False


@kvm_bp.route("/api/pools/<name>/fixperms", methods=["POST"])
@login_required
def fix_pool_permissions(name):
    d = request.json or {}
    path = _pool_path(name)
    if not path:
        return jsonify({"error": _("Unable to determine pool path")}), 400
    if d.get("parents"):
        parent = os.path.dirname(path.rstrip("/"))
        while parent not in ("/", ""):
            out, err, rc = _run(["chmod", "o+x", parent])
            if rc != 0:
                return _result(out, err, rc)
            parent = os.path.dirname(parent)
        return jsonify({"ok": True})
    cmd = ["chown"] + (["-R"] if d.get("recursive") else []) + ["libvirt-qemu:kvm", path]
    return _result(*_run(cmd, timeout=600))


# --- Volumes ---

def _list_pool_volumes(pool):
    out, err, rc = _virsh("vol-list", "--details", pool)
    if rc != 0:
        return []
    vols = []
    for line in out.strip().splitlines()[2:]:
        # Name and path may contain spaces; type/capacity/allocation are the last 5 tokens
        m = re.match(r"^\s*(.+?)\s+(/\S.*?)\s+(\S+)\s+([\d.]+ \S+)\s+([\d.]+ \S+)\s*$", line)
        # libvirt lists a dir pool's subfolders as "dir" volumes; they can't be attached
        if m and m.group(3) != "dir":
            vols.append({"name": m.group(1), "path": m.group(2), "type": m.group(3),
                         "capacity": m.group(4), "allocation": m.group(5), "pool": pool})
    return vols


@kvm_bp.route("/api/volumes")
@login_required
def list_all_volumes():
    out, _x,_x_ = _virsh("pool-list", "--name")
    vols = []
    for pool in [p.strip() for p in out.splitlines() if p.strip()]:
        vols += _list_pool_volumes(pool)
    if request.args.get("iso"):
        vols = [v for v in vols if v["name"].lower().endswith(".iso")]
    elif request.args.get("disks"):
        vols = [v for v in vols if not v["name"].lower().endswith(".iso")]
    return jsonify(vols)


@kvm_bp.route("/api/volumes/<pool>")
@login_required
def list_volumes(pool):
    return jsonify(_list_pool_volumes(pool))


@kvm_bp.route("/api/volumes/<pool>", methods=["POST"])
@login_required
def create_volume(pool):
    d = request.json or {}
    name = d.get("name", "").strip()
    fmt = d.get("format", "qcow2")
    size = d.get("size", 10)
    unit = d.get("unit", "G")
    if not name:
        return jsonify({"error": _("name required")}), 400
    if d.get("backing"):
        ppath = _pool_path(pool)
        if not ppath:
            return jsonify({"error": _("Unable to determine pool path")}), 400
        volname = name if name.endswith(".qcow2") else f"{name}.qcow2"
        out, err, rc = _run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", d["backing"],
                             os.path.join(ppath, volname)])
        _virsh("pool-refresh", pool)
        return _result(out, err, rc)
    volname = name if "." in name else f"{name}.{fmt}"
    return _result(*_virsh("vol-create-as", pool, volname, f"{size}{unit}", "--format", fmt))


@kvm_bp.route("/api/volumes/<pool>/<path:name>", methods=["DELETE"])
@login_required
def delete_volume(pool, name):
    return _result(*_virsh("vol-delete", name, "--pool", pool))


def _vms_using(path):
    """VMs (any state) whose definition points at path, so a move doesn't strand them."""
    out, _x, rc = _virsh("list", "--all", "--name")
    users = []
    for name in [n.strip() for n in out.splitlines() if n.strip()] if rc == 0 else []:
        try:
            root = _dom_xml(name, inactive=True)
        except RuntimeError:
            continue
        if any(s.get("file") == path for s in root.findall("devices/disk/source")):
            users.append(name)
    return users


@kvm_bp.route("/api/volumes/<pool>/<path:name>/move", methods=["POST"])
@login_required
def move_volume(pool, name):
    dest = (request.json or {}).get("dest", "").strip()
    if not name.lower().endswith(".iso") or "/" in name:
        return jsonify({"error": _("Only ISO files can be moved")}), 400
    if not dest or dest == pool:
        return jsonify({"error": _("Pick a different pool")}), 400
    src_dir, dest_dir = _pool_path(pool), _pool_path(dest)
    if not src_dir or not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"error": _("Both pools need a folder on this system")}), 400
    src, target = os.path.join(src_dir, name), os.path.join(dest_dir, name)
    if not os.path.isfile(src):
        return jsonify({"error": _("%(path)s not found", path=src)}), 404
    if os.path.exists(target):
        return jsonify({"error": _("%(name)s is already in pool %(pool)s", name=name, pool=dest)}), 400
    users = _vms_using(src)
    if users:
        return jsonify({"error": _("Eject it from %(names)s first", names=', '.join(users))}), 400

    def work(task):
        # mv copies then deletes across filesystems, which can take a while for big ISOs
        rc = run_command(task, ["mv", "-n", src, target])
        for p in (pool, dest):
            _virsh("pool-refresh", p)
        return rc
    return task_response(start_task(f"Move {name} to {dest}", work))


@kvm_bp.route("/api/volume/command", methods=["POST"])
@login_required
def volume_command():
    d = request.json or {}
    path = d.get("path", "")
    cmd = d.get("command")
    if not path or not os.path.exists(path):
        return jsonify({"error": _("Volume path not found")}), 404
    if cmd == "info":
        return _result(*_run(["qemu-img", "info", "--backing-chain", path], timeout=60))
    if cmd == "check":
        return task_response(start_command(f"Check {os.path.basename(path)}", ["qemu-img", "check", path]))
    if cmd == "shrink":
        return task_response(start_command(f"Shrink {os.path.basename(path)}",
                                           [os.path.join(BIN_DIR, "tn-shrink-disk"), path]))
    if cmd == "convert":
        fmt = d.get("format", "qcow2")
        if fmt not in ("qcow2", "raw", "vmdk", "vdi", "vhdx"):
            return jsonify({"error": _("Unsupported format")}), 400
        base, ext = os.path.splitext(path)
        new_path = (base if ext else path) + "." + fmt
        if os.path.exists(new_path):
            return jsonify({"error": _("%(path)s already exists", path=new_path)}), 400
        return task_response(start_command(f"Convert {os.path.basename(path)} → {fmt}",
                                           ["qemu-img", "convert", "-p", "-O", fmt, path, new_path]))
    return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400


@kvm_bp.route("/api/iso/download", methods=["POST"])
@login_required
def download_iso():
    d = request.json or {}
    url = d.get("url", "").strip()
    pool = d.get("pool", "")
    dest_dir = _pool_path(pool) if pool else d.get("path", "").strip()
    if not url or not dest_dir:
        return jsonify({"error": _("url and pool required")}), 400
    filename = (d.get("filename") or "").strip()
    if not filename:
        filename = os.path.basename(urllib.request.urlparse(url).path) or "download.iso"
        if not filename.lower().endswith(".iso"):
            filename = os.path.splitext(filename)[0] + ".iso"
    filename = os.path.basename(filename)
    dest = os.path.join(dest_dir, filename)
    if os.path.exists(dest) and not d.get("overwrite"):
        return jsonify({"error": _("%(name)s already exists. Enable overwrite to replace it.", name=filename)}), 400
    checksum = (d.get("checksum") or "").strip().lower()
    algos = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}
    if checksum and len(checksum) not in algos:
        return jsonify({"error": _("Unrecognized checksum length")}), 400

    def job(task):
        rc = run_command(task, ["wget", "--progress=dot:giga", f"--output-document={dest}", url])
        if rc != 0:
            return rc
        try:
            shutil.chown(dest, "libvirt-qemu", "kvm")
            os.chmod(dest, 0o660)
        except Exception as e:
            task.write(f"Warning: could not set ownership: {e}\n")
        if checksum:
            algo = algos[len(checksum)]
            task.write(f"Verifying {algo.upper()} checksum...\n")
            h = hashlib.new(algo)
            with open(dest, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != checksum:
                os.unlink(dest)
                task.write(f"Checksum mismatch:\n  expected: {checksum}\n  actual:   {h.hexdigest()}\n"
                           f"File has been deleted.\n")
                return 1
            task.write("Checksum OK.\n")
        if pool:
            _virsh("pool-refresh", pool)
        return 0

    return task_response(start_task(f"Download {filename}", job))


# --- LXC Containers ---

def _lxc(*args):
    return _virsh(*args, uri=_LXC_URI)


def _lxc_rootfs(name):
    """Parse domain XML to find the container's rootfs path."""
    out, _x, rc = _lxc("dumpxml", name)
    if rc != 0:
        return None
    try:
        root = ET.fromstring(out)
        for fs in root.findall(".//devices/filesystem"):
            tgt = fs.find("target")
            if tgt is not None and tgt.get("dir") == "/":
                src = fs.find("source")
                return src.get("dir") if src is not None else None
        return None
    except Exception:
        return None


def _lxc_snap_dir(name, rootfs):
    parent = os.path.dirname(os.path.abspath(rootfs))
    return os.path.join(parent, f".{name}-snapshots")


@kvm_bp.route("/api/lxc")
@login_required
def list_lxc():
    out, _x, rc = _lxc("list", "--all", "--name")
    if rc != 0:
        return jsonify([])
    containers = []
    for name in [n.strip() for n in out.splitlines() if n.strip()]:
        info = _kv(_lxc("dominfo", name)[0])
        containers.append({
            "name": name,
            "state": info.get("State", ""),
            "vcpus": info.get("CPU(s)", "—"),
            "memory": _fmt_mem(info.get("Used memory", info.get("Max memory", ""))),
            "autostart": info.get("Autostart", "disable") == "enable",
            "rootfs": _lxc_rootfs(name) or "—",
        })
    return jsonify(containers)


_LXC_IMAGES = "https://images.linuxcontainers.org"


def _lxc_open(url, timeout=60):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ThothNAS/1.0"}), timeout=timeout)


def _lxc_index() -> list:
    """The image server's list: [distro, release, arch, variant, build, folder]."""
    with _lxc_open(f"{_LXC_IMAGES}/meta/1.0/index-system", timeout=10) as r:
        rows = [line.strip().split(";") for line in r.read().decode().splitlines()]
    return [p for p in rows if len(p) >= 6]


def _lxc_download(image, folder):
    """An image's newest root filesystem archive as an open, unnamed file in
    folder, checked against its published checksum before root unpacks it."""
    path = next((p[5] for p in _lxc_index() if p[:4] == image), "")
    if not re.fullmatch(r"/images/[\w./:+-]+/", path) or ".." in path:
        raise ValueError("the image server doesn't have this image any more")
    with _lxc_open(f"{_LXC_IMAGES}{path}SHA256SUMS") as r:
        sums = dict(reversed(line.split(None, 1)) for line in r.read().decode().splitlines() if " " in line)
    archive, digest = tempfile.TemporaryFile(dir=folder), hashlib.sha256()
    try:
        with _lxc_open(f"{_LXC_IMAGES}{path}rootfs.tar.xz") as r:
            while chunk := r.read(1 << 20):
                digest.update(chunk)
                archive.write(chunk)
        if digest.hexdigest() != sums.get("rootfs.tar.xz"):
            raise ValueError("the download doesn't match its published checksum")
        archive.seek(0)
    except BaseException:
        archive.close()
        raise
    return archive


@kvm_bp.route("/api/lxc", methods=["POST"])
@login_required
def create_lxc():
    d = request.json or {}
    name = d.get("name", "").strip()
    rootfs = d.get("rootfs", "").strip()
    if not name or not rootfs:
        return jsonify({"error": _("name and rootfs required")}), 400

    vcpus = int(d.get("vcpus", 1))
    memory = int(d.get("memory", 512))
    memory_mib = memory * 1024 if d.get("memory_unit", "MiB") == "GiB" else memory
    net_type = d.get("net_type", "network")
    network = d.get("network", "default")
    image = d.get("image", "").strip()

    try:
        os.makedirs(rootfs, exist_ok=True)
    except Exception as e:
        return jsonify({"error": _("Cannot create rootfs directory: %(error)s", error=e)}), 500

    # The XML first, so a mistake shows before the image download
    source = "bridge" if net_type == "bridge" else "network"
    xml, err, rc = _run(["virt-install", "--connect", _LXC_URI, "--container", "--print-xml",
                         "--name", name, "--memory", str(memory_mib), "--vcpus", str(vcpus),
                         "--filesystem", f"source.dir={_vopt(rootfs)},target.dir=/",
                         "--network", f"{source}={_vopt(network)}",
                         "--clock", "offset=utc"])
    if rc != 0:
        return _result("", err, rc)

    if image and image != "none":
        parts = image.split(";")
        if len(parts) >= 4:
            try:
                with _lxc_download(parts[:4], os.path.dirname(rootfs)) as archive:
                    r = subprocess.run(["tar", "xJ", "-C", rootfs], stdin=archive,
                                       capture_output=True, timeout=600)
                if r.returncode != 0:
                    return jsonify({"error": _("Image extract failed: %(error)s", error=r.stderr.decode())}), 500
            except Exception as e:
                return jsonify({"error": _("Image download error: %(error)s", error=e)}), 500

    out, err, rc = _define(xml, uri=_LXC_URI)
    if rc == 0 and d.get("autostart"):
        _lxc("autostart", name)
    return _result(out, err, rc)


@kvm_bp.route("/api/lxc/<name>/command", methods=["POST"])
@login_required
def lxc_command(name):
    cmd = (request.json or {}).get("command")
    valid = {
        "start":    ["start", name],
        "shutdown": ["shutdown", name],
        "destroy":  ["destroy", name],
        "reboot":   ["reboot", name],
        "suspend":  ["suspend", name],
        "resume":   ["resume", name],
    }
    if cmd not in valid:
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    return _result(*_lxc(*valid[cmd]))


@kvm_bp.route("/api/lxc/<name>", methods=["DELETE"])
@login_required
def delete_lxc(name):
    remove_rootfs = request.args.get("rootfs", "false").lower() == "true"
    rootfs = _lxc_rootfs(name) if remove_rootfs else None
    _lxc("destroy", name)  # Stop if running; ignore error
    out, err, rc = _lxc("undefine", name)
    if rc == 0 and remove_rootfs and rootfs and rootfs != "/" and os.path.isdir(rootfs):
        try:
            shutil.rmtree(rootfs)
        except Exception as e:
            logger.warning("Failed to remove rootfs %s: %s", rootfs, e)
    return _result(out, err, rc)


@kvm_bp.route("/api/lxc/<name>/info")
@login_required
def lxc_info(name):
    out, err, rc = _lxc("dominfo", name)
    if rc != 0:
        return jsonify({"error": err}), 404
    info = _kv(out)
    rootfs = _lxc_rootfs(name)
    if rootfs:
        info["Rootfs"] = rootfs
    return jsonify(info)


@kvm_bp.route("/api/lxc/<name>/autostart", methods=["POST"])
@login_required
def lxc_autostart(name):
    enable = (request.json or {}).get("enable", True)
    args = ["autostart"] + ([] if enable else ["--disable"]) + [name]
    out, err, rc = _lxc(*args)
    return jsonify({"ok": rc == 0, "stderr": err})


@kvm_bp.route("/api/lxc/<name>/snapshots")
@login_required
def lxc_snapshots(name):
    rootfs = _lxc_rootfs(name)
    if not rootfs:
        return jsonify([])
    sd = _lxc_snap_dir(name, rootfs)
    if not os.path.exists(sd):
        return jsonify([])
    snaps = []
    for entry in sorted(os.listdir(sd)):
        if entry.endswith(".tar.gz"):
            snaps.append({"name": entry[:-7], "type": "tar"})
        elif os.path.isdir(os.path.join(sd, entry)) and not entry.startswith("."):
            snaps.append({"name": entry, "type": "btrfs"})
    return jsonify(snaps)


@kvm_bp.route("/api/lxc/<name>/snapshots", methods=["POST"])
@login_required
def lxc_create_snapshot(name):
    snap_name = (request.json or {}).get("name", "").strip() or time.strftime("%Y%m%d%H%M%S")
    rootfs = _lxc_rootfs(name)
    if not rootfs:
        return jsonify({"error": _("rootfs not found")}), 404
    sd = _lxc_snap_dir(name, rootfs)
    os.makedirs(sd, exist_ok=True)
    r = subprocess.run(
        ["btrfs", "subvolume", "snapshot", "-r", rootfs, os.path.join(sd, snap_name)],
        capture_output=True, text=True
    )
    if r.returncode == 0:
        return jsonify({"ok": True, "type": "btrfs"})
    tar_path = os.path.join(sd, f"{snap_name}.tar.gz")
    r = subprocess.run(["tar", "czf", tar_path, "-C", rootfs, "."],
                       capture_output=True, text=True, timeout=1800)
    return jsonify({"ok": r.returncode == 0, "stderr": r.stderr, "type": "tar"})


@kvm_bp.route("/api/lxc/<name>/snapshots/<snap>", methods=["DELETE"])
@login_required
def lxc_delete_snapshot(name, snap):
    rootfs = _lxc_rootfs(name)
    if not rootfs:
        return jsonify({"error": _("rootfs not found")}), 404
    sd = _lxc_snap_dir(name, rootfs)
    btrfs_path = os.path.join(sd, snap)
    tar_path = os.path.join(sd, f"{snap}.tar.gz")
    if os.path.isdir(btrfs_path):
        r = subprocess.run(["btrfs", "subvolume", "delete", btrfs_path],
                           capture_output=True, text=True)
        if r.returncode != 0:
            shutil.rmtree(btrfs_path, ignore_errors=True)
        return jsonify({"ok": True})
    elif os.path.exists(tar_path):
        os.unlink(tar_path)
        return jsonify({"ok": True})
    return jsonify({"error": _("Snapshot '%(name)s' not found", name=snap)}), 404


@kvm_bp.route("/api/lxc/<name>/snapshots/<snap>/revert", methods=["POST"])
@login_required
def lxc_revert_snapshot(name, snap):
    rootfs = _lxc_rootfs(name)
    if not rootfs:
        return jsonify({"error": _("rootfs not found")}), 404
    sd = _lxc_snap_dir(name, rootfs)
    state_out, _x,_x_ = _lxc("domstate", name)
    if "running" in state_out.lower():
        _lxc("shutdown", name)
        time.sleep(3)
        _lxc("destroy", name)
    btrfs_path = os.path.join(sd, snap)
    tar_path = os.path.join(sd, f"{snap}.tar.gz")
    if os.path.isdir(btrfs_path):
        shutil.rmtree(rootfs, ignore_errors=True)
        os.makedirs(rootfs)
        r = subprocess.run(["btrfs", "subvolume", "snapshot", btrfs_path, rootfs],
                           capture_output=True, text=True)
        if r.returncode == 0:
            return jsonify({"ok": True, "type": "btrfs"})
    if os.path.exists(tar_path):
        shutil.rmtree(rootfs, ignore_errors=True)
        os.makedirs(rootfs)
        r = subprocess.run(["tar", "xzf", tar_path, "-C", rootfs],
                           capture_output=True, text=True, timeout=1800)
        return jsonify({"ok": r.returncode == 0, "stderr": r.stderr})
    return jsonify({"error": _("Snapshot '%(name)s' not found", name=snap)}), 404


@kvm_bp.route("/api/lxc/images")
@login_required
def lxc_images():
    arch_map = {"x86_64": "amd64", "aarch64": "arm64", "armv7l": "armhf", "i686": "i386"}
    arch = arch_map.get(_ARCH, "amd64")
    try:
        seen, images = set(), []
        for parts in _lxc_index():
            if parts[2] == arch and parts[3] == "default":
                img_id = f"{parts[0]};{parts[1]};{parts[2]};{parts[3]}"
                if img_id not in seen:
                    seen.add(img_id)
                    images.append({"id": img_id, "name": f"{parts[0]} {parts[1]}"})
        return jsonify(images)
    except Exception as e:
        logger.warning("Failed to fetch LXC images: %s", e)
        return jsonify({"error": str(e)}), 500


# --- OS enumeration / host devices ---

OS_VARIANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _osinfo(*filters) -> list:
    """Operating systems from the osinfo database: [{"id": short id, "name",
    "uri"}], or [] when osinfo-query (libosinfo-bin) isn't installed."""
    try:
        r = subprocess.run(["osinfo-query", "--sort=name", "--fields=short-id,name,id", "os", *filters],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return []
    oses = []
    for line in r.stdout.splitlines()[2:] if r.returncode == 0 else []:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 3 and parts[0]:
            oses.append({"id": parts[0], "name": parts[1], "uri": parts[2]})
    return oses


@kvm_bp.route("/api/oslist")
@login_required
def os_list():
    oses = [{"id": o["id"], "name": o["name"]} for o in _osinfo()]
    return jsonify(oses or [{"id": "generic", "name": "Generic"}])


@kvm_bp.route("/api/host/disks")
@login_required
def host_disks():
    out, _x,_x_ = _run([os.path.join(BIN_DIR, "tn-disk-list.sh")])
    return jsonify([l for l in out.splitlines() if l.strip()])


@kvm_bp.route("/api/host/optical")
@login_required
def host_optical():
    return jsonify(sorted("/dev/" + os.path.basename(p) for p in glob.glob("/sys/class/block/sr*")
                          if os.path.exists("/dev/" + os.path.basename(p))))


# --- Monitor ---

def _domstats(uri):
    out, _x, rc = _virsh("domstats", "--raw", uri=uri, timeout=30)
    if rc != 0:
        return []
    doms, cur = [], None
    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"^Domain: '(.*)'$", line)
        if m:
            cur = {"name": m.group(1), "kind": "lxc" if uri == _LXC_URI else "vm", "raw": {}}
            doms.append(cur)
        elif cur is not None and "=" in line:
            k, _x, v = line.partition("=")
            cur["raw"][k] = v
    result = []
    for d in doms:
        r = d.pop("raw")

        def num(key):
            try:
                return int(r.get(key, 0))
            except ValueError:
                return 0

        blocks = num("block.count")
        nets = num("net.count")
        result.append({
            **d,
            "state": num("state.state"),
            "cpu_time": num("cpu.time"),
            "vcpus": num("vcpu.current") or num("vcpu.maximum") or 1,
            "mem_current": num("balloon.current"),
            "mem_max": num("balloon.maximum"),
            "mem_rss": num("balloon.rss"),
            "block_rd": sum(num(f"block.{i}.rd.bytes") for i in range(blocks)),
            "block_wr": sum(num(f"block.{i}.wr.bytes") for i in range(blocks)),
            "net_rx": sum(num(f"net.{i}.rx.bytes") for i in range(nets)),
            "net_tx": sum(num(f"net.{i}.tx.bytes") for i in range(nets)),
        })
    return result


@kvm_bp.route("/api/monitor")
@login_required
def monitor():
    return jsonify({"ts": time.time(), "domains": _domstats(_QEMU_URI) + _domstats(_LXC_URI)})


# --- Memory sharing (KSM) ---

def _ksm_units() -> list:
    return [u for u in KSM_UNITS if any(os.path.exists(f"{d}/{u}.service")
                                        for d in ("/usr/lib/systemd/system", "/lib/systemd/system"))]


def _ksm_read(name) -> int:
    try:
        with open(f"{KSM_DIR}/{name}") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def _ksm_apply(enabled, write) -> int:
    if not os.path.exists(f"{KSM_DIR}/run"):
        write("This kernel has no memory sharing (KSM).\n")
        return 0
    units = _ksm_units()
    if not units:
        write("ksmtuned isn't installed; update KVM on the Features page.\n")
        return 1
    rc = 0
    for unit in units:
        rc = svc.apply(unit, enabled, write) or rc
    if not enabled:
        # Stop merging; pages already shared split again as guests write to them
        try:
            with open(f"{KSM_DIR}/run", "w") as f:
                f.write("0")
        except OSError as e:
            write(f"Couldn't stop KSM: {e}\n")
            rc = rc or 1
    return rc


@kvm_bp.route("/api/ksm")
@login_required
def ksm_state():
    page = os.sysconf("SC_PAGE_SIZE")
    return jsonify({
        "supported": os.path.exists(f"{KSM_DIR}/run"),
        "installed": bool(_ksm_units()),
        "enabled": svc.settings(PREFIX, DEFAULTS)["ksm"] == "1",
        "active": any(svc.active(u) for u in _ksm_units()),
        "running": _ksm_read("run") == 1,
        # pages_sharing counts the duplicates that no longer take memory of their own
        "saved": _ksm_read("pages_sharing") * page,
        "shared": _ksm_read("pages_shared") * page,
    })


@kvm_bp.route("/api/ksm", methods=["PUT"])
@login_required
def ksm_settings():
    enabled = svc.flag((request.get_json(silent=True) or {}).get("enabled"))
    svc.save_settings(PREFIX, {"ksm": enabled})
    return task_response(start_task("Memory sharing (KSM)", lambda task: _ksm_apply(enabled, task.write)))


# --- Starting at boot ---
# libvirtd starts the guests set to start with the host. One drop-in holds it
# until the storage pools' folders are mounted, so a guest whose disk is on a
# data disk doesn't fail at boot; another, if set, until some time after boot,
# for guests that need something slower up first (a network share, another
# server).

DROPIN_DIR = "/etc/systemd/system/libvirtd.service.d"
POOL_DROPIN = DROPIN_DIR + "/thothnas-wait-pools.conf"
DELAY_DROPIN = DROPIN_DIR + "/thothnas-start-delay.conf"
STORAGE_DIR = "/etc/libvirt/storage"
LIBVIRTD = "/usr/sbin/libvirtd"
MAX_START_DELAY = 3600


def _pool_paths() -> list:
    """The folders of the defined pools, read from libvirt's own files, not
    virsh: this also runs when ThothNAS starts, where asking would start
    libvirtd (socket activation) before the mounts it should wait for, and
    a libvirtd that doesn't answer mustn't hang it. Pools on devices
    (/dev/...) have nothing to mount."""
    paths = set()
    for f in glob.glob(f"{STORAGE_DIR}/*.xml"):
        try:
            p = ET.parse(f).getroot().findtext("target/path")
        except (OSError, ET.ParseError):
            continue
        if p and p.startswith("/") and not p.startswith("/dev/"):
            paths.add(os.path.normpath(p))
    return sorted(paths)


def _start_delay() -> int:
    try:
        return min(max(int(svc.settings(PREFIX, DEFAULTS)["startdelay"]), 0), MAX_START_DELAY)
    except ValueError:
        return 0


def _dropins() -> dict:
    """{path: text, or None for no file}."""
    paths, delay = _pool_paths(), _start_delay()
    # WantsMountsFor= (systemd 256) finds the mount units itself: those of
    # the folder and every folder above it. Wants, not Requires: a disk that
    # fails to mount shouldn't keep the guests on other disks down.
    pools = ("# Written by ThothNAS (KVM / VMs): start after the storage pools' folders are mounted\n[Unit]\n"
             + "".join(f"WantsMountsFor={svc.sd_quote(p, exec_line=False)}\n" for p in paths)) if paths else None
    # Counted from boot, not from each start: libvirtd quits after two idle
    # minutes and is started again on demand, which mustn't wait each time.
    # The start timeout (90s) covers the wait too, so it grows with it.
    wait = (f"# Written by ThothNAS (KVM / VMs): start no sooner than {delay}s after boot\n[Service]\n"
            f"ExecStartPre=/bin/sh -c 'left=$$(({delay} - $$(cut -d. -f1 /proc/uptime))); "
            f"[ \"$$left\" -le 0 ] || sleep \"$$left\"'\n"
            f"TimeoutStartSec={delay + 90}\n") if delay else None
    return {POOL_DROPIN: pools, DELAY_DROPIN: wait}


def sync_dropins(write=None) -> int:
    """Write libvirtd's drop-ins as the pools and the setting now are. They
    apply from libvirtd's next start; it isn't restarted for them."""
    # An uninstall keeps libvirt's configuration, so its folder isn't enough
    if not (os.path.isdir(STORAGE_DIR) and os.path.exists(LIBVIRTD)):
        return 0
    changed = False
    for path, text in _dropins().items():
        if text:
            changed |= svc.write_file(path, text, makedirs=True)
        elif os.path.exists(path):
            os.remove(path)
            changed = True
    if not changed:
        return 0
    if write:
        write("Updated libvirtd's start settings; they apply from its next start.\n")
    return svc.systemctl("daemon-reload", write=write)


def _sync_dropins_quietly():
    try:
        sync_dropins()
    except OSError:
        logger.exception("writing libvirtd's drop-ins")


@kvm_bp.route("/api/startup")
@login_required
def startup_state():
    return jsonify({"startdelay": _start_delay(), "pools": _pool_paths()})


@kvm_bp.route("/api/startup", methods=["PUT"])
@login_required
def startup_settings():
    raw = str((request.get_json(silent=True) or {}).get("startdelay", 0)).strip()
    # Whole seconds only: int() would take 1.5 as 1
    delay = int(raw) if re.fullmatch(r"\d{1,5}", raw) else -1
    if not 0 <= delay <= MAX_START_DELAY:
        return jsonify({"error": _("The start delay must be a whole number of seconds from 0 to %(max)s.",
                                   max=MAX_START_DELAY)}), 400
    svc.save_settings(PREFIX, {"startdelay": str(delay)})
    try:
        rc = sync_dropins()
    except OSError as e:
        return jsonify({"error": str(e)}), 500
    if rc:
        return jsonify({"error": _("systemd couldn't reload its settings.")}), 500
    return jsonify({"ok": True})


# --- Appliance installers ---

_APPLIANCES = {
    "homeassistant": ("tn-install-homeassistant", ["version", "memory", "vcpus"]),
    "omv8":          ("tn-install-omv8", ["version", "memory", "vcpus", "disksize"]),
    "ipfire":        ("tn-install-ipfire", ["version", "core", "memory", "vcpus", "disksize"]),
    "redox":         ("tn-install-redox", ["memory", "vcpus"]),
    "talos":         ("tn-install-talos", ["version", "memory", "vcpus", "disksize"]),
}
# Pools, networks and VM names become paths and arguments in the installers
APPLIANCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
APPLIANCE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")


@kvm_bp.route("/api/appliances/<app>", methods=["POST"])
@login_required
def install_appliance(app):
    if app not in _APPLIANCES:
        return jsonify({"error": _("Unknown appliance %(name)s", name=app)}), 404
    d = request.json or {}
    script, extra = _APPLIANCES[app]
    base = [str(d.get(k) or "").strip() for k in ("pool", "nettype", "netname", "vmname")]
    if not all(base):
        return jsonify({"error": _("pool, network and VM name required")}), 400
    args = [str(d.get(k, "")).strip() for k in extra]
    if any(not a for a in args):
        return jsonify({"error": _("Missing value: %(names)s", names=', '.join(k for k, a in zip(extra, args) if not a))}), 400
    # The installers are shell scripts that build paths and download
    # addresses from these, so each is held to what it can be
    pool, nettype, netname, vmname = base
    if nettype not in ("network", "bridge"):
        return jsonify({"error": _("network type: network or bridge")}), 400
    for label, value in ((N_("pool"), pool), (N_("network"), netname), (N_("VM name"), vmname)):
        if not APPLIANCE_NAME_RE.match(value):
            return jsonify({"error": _("%(label)s: letters, digits, '.', '_' and '-' only", label=_(label))}), 400
    for k, a in zip(extra, args):
        if not (a.isdigit() if k in ("memory", "vcpus", "disksize") else APPLIANCE_VERSION_RE.match(a)):
            return jsonify({"error": _("%(name)s: a whole number", name=k) if k in ('memory', 'vcpus', 'disksize') else _("%(name)s: not a version", name=k)}), 400
    cmd = [os.path.join(BIN_DIR, script)] + base + args
    return task_response(start_command(f"Install {app} as {vmname}", cmd))


# --- Backup restore points ---

def _backup_info(path, vmname, date, cache):
    """Backup type and the chain a restore point belongs to (from the chain manifest)."""
    vm_dir = os.path.join(path, vmname)
    direct = os.path.join(vm_dir, date)
    if os.path.isdir(direct) and not os.path.exists(os.path.join(direct, "manifest")):
        return {"type": "Full", "chain": "-"}
    if vm_dir not in cache:
        mapping = {}
        for manifest in glob.glob(os.path.join(vm_dir, "*", "manifest")):
            chain = os.path.basename(os.path.dirname(manifest))
            with open(manifest) as f:
                for line in f:
                    parts = line.strip().split("|")
                    if len(parts) >= 2:
                        mapping[parts[1].strip()] = {
                            "type": "Incremental" if parts[0].strip() == "incr" else "Full",
                            "chain": chain,
                        }
        cache[vm_dir] = mapping
    return cache[vm_dir].get(date, {"type": "Full", "chain": "-"})


def _backup_sizes(path, vmname, date, chain):
    vm_dir = os.path.join(path, vmname)
    if chain == "-":
        d = os.path.join(vm_dir, date)
        files = glob.glob(os.path.join(d, "*")) if os.path.isdir(d) else []
    else:
        files = glob.glob(os.path.join(vm_dir, chain, f"*_{date}_*.qcow2"))
    logical = actual = 0
    found = False
    for f in files:
        if os.path.isfile(f):
            st = os.stat(f)
            logical += st.st_size
            actual += st.st_blocks * 512
            found = True
    return (logical, actual) if found else (None, None)


@kvm_bp.route("/api/restorepoints")
@login_required
def list_restore_points():
    points = []
    if not os.path.exists(BACKUP_LIST):
        return jsonify(points)
    cache = {}
    with open(BACKUP_LIST) as f:
        for row in csv.reader(f):
            if len(row) < 5:
                continue
            _x, path, vmname, date, used = row[:5]
            info = _backup_info(path, vmname, date, cache)
            logical, actual = _backup_sizes(path, vmname, date, info["chain"])
            points.append({
                "path": path, "vmname": vmname, "date": date,
                "type": info["type"], "chain": info["chain"],
                "size": logical if logical is not None else used,
                "actual": actual,
            })
    return jsonify(points)


@kvm_bp.route("/api/restorepoints/delete", methods=["POST"])
@login_required
def delete_restore_point():
    """Delete a restore point. Deleting any member of an incremental chain removes the
    whole chain, so an incremental is never left without the backups it depends on."""
    d = request.json or {}
    path, vmname, date = d.get("path", ""), d.get("vmname", ""), d.get("date", "")
    if not (path and vmname and date):
        return jsonify({"error": _("path, vmname and date required")}), 400
    vm_dir = os.path.join(path, vmname)
    direct = os.path.join(vm_dir, date)
    chain_dir = ""
    if os.path.isdir(direct):
        chain_dir = direct
    else:
        for manifest in glob.glob(os.path.join(vm_dir, "*", "manifest")):
            with open(manifest) as f:
                if any(len(p) >= 2 and p[1].strip() == date
                       for p in (l.strip().split("|") for l in f)):
                    chain_dir = os.path.dirname(manifest)
                    break
    dates = {date}
    if chain_dir and os.path.exists(os.path.join(chain_dir, "manifest")):
        with open(os.path.join(chain_dir, "manifest")) as f:
            dates = {p[1].strip() for p in (l.strip().split("|") for l in f) if len(p) >= 2}
    if chain_dir and os.path.isdir(chain_dir) and len(chain_dir) > 2:
        shutil.rmtree(chain_dir, ignore_errors=True)
    if os.path.exists(BACKUP_LIST):
        with open(BACKUP_LIST) as f:
            lines = f.read().splitlines()
        kept = []
        for line in lines:
            row = next(csv.reader([line]), [])
            if (len(row) >= 4 and row[1].rstrip("/") == path.rstrip("/")
                    and row[2] == vmname and row[3] in dates):
                continue
            kept.append(line)
        if len(kept) != len(lines):
            with open(BACKUP_LIST, "w") as f:
                f.write("\n".join(kept) + ("\n" if kept else ""))
    return jsonify({"ok": True, "removed": sorted(dates)})


@kvm_bp.route("/api/restorepoints/restore", methods=["POST"])
@login_required
def restore_point():
    d = request.json or {}
    path, vmname, date = d.get("path", ""), d.get("vmname", ""), d.get("date", "")
    if not (path and vmname and date):
        return jsonify({"error": _("path, vmname and date required")}), 400
    newname = (d.get("newname") or "").strip() or vmname
    cmd = [os.path.join(BIN_DIR, "tn-restore-vm"), "-d", path, "-r", newname, "-t", date, "-v", vmname]
    if (d.get("newpath") or "").strip():
        cmd += ["-l", d["newpath"].strip()]
    return task_response(start_command(f"Restore {vmname} ({date}) as {newname}", cmd))


def sync_list_cmd():
    """tn-sync-vm-backups-list, also adding backups found in the jobs' folders
    (made before the list existed, or after it was lost)."""
    cmd = [os.path.join(BIN_DIR, "tn-sync-vm-backups-list")]
    with get_db() as conn:
        for (path,) in conn.execute("SELECT DISTINCT backup_path FROM kvm_backups"):
            if path:
                cmd += ["-a", path]
    return cmd


@kvm_bp.route("/api/restorepoints/sync", methods=["POST"])
@login_required
def sync_restore_points():
    return task_response(start_command("Sync backup list", sync_list_cmd()))


# --- Backup Jobs ---

def _job_values(d):
    return (d.get("name"), d.get("vm_name"), d.get("backup_path"),
            1 if d.get("enabled", True) else 0, (d.get("cron") or "").strip() or None,
            int(d.get("keep_count") or 0), 1 if d.get("compress") else 0,
            1 if d.get("incremental") else 0, int(d.get("full_interval") or 0),
            1 if d.get("poweroff") else 0, 1 if d.get("samefmt") else 0,
            d.get("email") or None)


def _validate_job(d):
    if not all(d.get(k) for k in ("name", "vm_name", "backup_path")):
        return _("name, vm_name, backup_path required")
    if _vm_name_error(str(d["vm_name"])):
        return _vm_name_error(str(d["vm_name"]))
    if not str(d["backup_path"]).startswith("/") or re.search(r"[\x00-\x1f]", str(d["backup_path"])):
        return _("the backup folder is an absolute path")
    try:
        if any(int(d.get(k) or 0) < 0 for k in ("keep_count", "full_interval")):
            return _("keep and full backup interval can't be negative")
    except (TypeError, ValueError):
        return _("keep and full backup interval are numbers")
    if svc.backup_dest_error(d["backup_path"]):
        return svc.backup_dest_error(d["backup_path"])
    if (d.get("cron") or "").strip() and not valid_cron(d["cron"]):
        return _("Invalid cron schedule")
    return None


@kvm_bp.route("/api/backups")
@login_required
def list_backups():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM kvm_backups ORDER BY name").fetchall()
    return jsonify([dict(r) for r in rows])


@kvm_bp.route("/api/backups", methods=["POST"])
@login_required
def create_backup():
    d = request.json or {}
    err = _validate_job(d)
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "INSERT INTO kvm_backups (name, vm_name, backup_path, enabled, cron, keep_count, compress, "
            "incremental, full_interval, poweroff, samefmt, email) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            _job_values(d)
        )
    sync_cron()
    return jsonify({"ok": True})


@kvm_bp.route("/api/backups/<int:backup_id>", methods=["PUT"])
@login_required
def update_backup(backup_id):
    d = request.json or {}
    err = _validate_job(d)
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "UPDATE kvm_backups SET name=?, vm_name=?, backup_path=?, enabled=?, cron=?, keep_count=?, "
            "compress=?, incremental=?, full_interval=?, poweroff=?, samefmt=?, email=? WHERE id=?",
            _job_values(d) + (backup_id,)
        )
    sync_cron()
    return jsonify({"ok": True})


@kvm_bp.route("/api/backups/<int:backup_id>", methods=["DELETE"])
@login_required
def delete_backup(backup_id):
    with get_db() as conn:
        conn.execute("DELETE FROM kvm_backups WHERE id = ?", (backup_id,))
    sync_cron()
    return jsonify({"ok": True})


@kvm_bp.route("/api/backups/<int:backup_id>/run", methods=["POST"])
@login_required
def run_backup(backup_id):
    with get_db() as conn:
        backup = conn.execute("SELECT * FROM kvm_backups WHERE id = ?", (backup_id,)).fetchone()
    if not backup:
        return jsonify({"error": _("Backup not found")}), 404
    return task_response(start_command(f"Backup job {backup['name']}", backup_job_cmd(dict(backup))))


# --- Configuration restore (restore.py) ---

register_apply("kvm-ksm", lambda write: _ksm_apply(svc.settings(PREFIX, DEFAULTS)["ksm"] == "1", write),
               "services", feature="kvm")
register_apply("kvm-startup", sync_dropins, "services", feature="kvm")

# Folders this section uses (svc.path_users)
svc.register_paths("KVM / VMs", "/kvm/", svc.paths_query("SELECT 'backup ' || name, backup_path FROM kvm_backups"))
svc.register_backup_dests("KVM / VMs", "/kvm/", svc.paths_query("SELECT 'backup ' || name, backup_path FROM kvm_backups"))


def _pool_folders():
    out, _x, rc = _virsh("pool-list", "--all", "--name")
    pools = [p.strip() for p in out.splitlines() if p.strip()] if rc == 0 else []
    return [(f"storage pool {p}", _pool_path(p) or "") for p in pools]


svc.register_paths("KVM / VMs", "/kvm/", _pool_folders)

# Moving a VM to another ThothNAS; it adds its routes to kvm_bp
from modules import vmmigrate  # noqa: E402,F401
