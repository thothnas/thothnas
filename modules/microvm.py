#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""MicroVMs: Firecracker virtual machines that boot in about a second, from a
library of kernel + root filesystem images.

Each VM runs as the tn-microvm@<name> systemd unit (bin/tn-microvm-run). The
scripts read their settings from JSON files under CONF_DIR, which _sync_conf()
rewrites from the database after every change. VM folders, images and
snapshots live in one storage folder (the Settings tab); backups go to any
folder and are listed in BACKUP_LIST, which tn-microvm-backup appends to."""

import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import shutil
import subprocess
import time
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, insert_row, update_row, save_row, get_row
from features import BIN_DIR, Feature, guard_blueprint, not_on_arm32, register
from i18n import N_, gettext as _, ngettext
from restore import register_apply
from modules import hardware, svc
from scheduler import sync_cron, valid_cron
from tasks import run_command, start_task, task_response

logger = logging.getLogger(__name__)
microvm_bp = Blueprint("microvm", __name__)

# The pinned Firecracker release; changing it makes the Features page offer
# an update, which downloads the new one (ansible/microvm/post_install.yml)
FC_VERSION = "1.19.0"
FC_BIN = "/usr/local/bin/firecracker"
UNIT_FILE = "/etc/systemd/system/tn-microvm@.service"
CONF_DIR = "/etc/thothnas/microvm"
RUN_DIR = "/run/thothnas-microvm"
DHCP_RUN_DIR = "/run/thothnas-microvm-dhcp"
NAT_IPS_DIR = "/var/lib/thothnas-microvm/nat-ips"
BACKUP_LIST = "/etc/thothnas/microvm-backup.list"
BACKUP_LOG = "/var/log/thothnas-microvm-backup.log"
# Jailed VMs each get their own uid/gid, allocated upwards from here: clear
# of regular users, systemd's dynamic users and the usual container subuid
# ranges. They need no passwd entries.
JAIL_UID_BASE = 1500000000
PREFIX = "microvm_"
DEFAULTS = {"storage": ""}

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
# Also the ext4 label, which holds at most 16 characters
DISK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,15}$")
IMAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9_.-]{0,40}$")
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
URL_RE = re.compile(r"^https?://[^\s'\"<>]+$")
SNAP_ID_RE = re.compile(r"^[0-9a-f]{16}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ARCHES = ("x86_64", "aarch64")

# Firecracker's CI quickstart images. Its CI bucket only publishes rootfs
# images as squashfs since v1.12; tn-microvm-image-download repacks them.
# It publishes no checksums: these were taken from the files on 2026-12-23,
# so a file changed since then is refused.
CATALOG = [
    {"name": "ubuntu-24.04", "arch": "x86_64", "version": "fc1.15-5.10.245",
     "description": "Ubuntu 24.04 minimal (Firecracker CI quickstart image)",
     "kernel_url": "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/vmlinux-5.10.245",
     "rootfs_url": "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/ubuntu-24.04.squashfs",
     "kernel_sha256": "c453f36520d2f2792ab8e4532a814e4a647a4a41a4c94d4e9083a502800159b1",
     "rootfs_sha256": "68321e0482baeb3844dafe8a6b08a6902401a7afc41fbfd8c3d9ea08aadd244f"},
    {"name": "ubuntu-24.04", "arch": "aarch64", "version": "fc1.15-5.10.245",
     "description": "Ubuntu 24.04 minimal (Firecracker CI quickstart image)",
     "kernel_url": "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-5.10.245",
     "rootfs_url": "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/ubuntu-24.04.squashfs",
     "kernel_sha256": "f88e4f934b8d9c3f3a58a4df24c3cef4e6d94976d34a9360525c008e7e5df0a7",
     "rootfs_sha256": "0efb6a3ff2982baa6ca7e3d940966516ba7ddd2df5deb3e6c2161d369a15d608"},
]


def _fc_version() -> str:
    try:
        r = subprocess.run([FC_BIN, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    m = re.search(r"v(\d+\.\d+\.\d+)", r.stdout)
    return m.group(1) if m else ""


def _ready() -> bool:
    return bool(shutil.which("dtach") and shutil.which("jq") and os.path.exists(FC_BIN)
                and os.path.exists(UNIT_FILE))


def _update_reason() -> str:
    version = _fc_version()
    if not version:
        return _("Firecracker is not installed")
    if version != FC_VERSION:
        return f"Firecracker {version} → {FC_VERSION}"
    if not os.path.exists(UNIT_FILE):
        return _("its systemd units are missing")
    return ""


def _in_use() -> str:
    running = [n for n, s in _states(_vm_names()).items() if s not in ("stopped", "error")]
    return ngettext("microVM %(names)s is running; stop it first", "microVMs are running (%(names)s); stop them first",
                    len(running), names=', '.join(running)) if running else ""


_ARM32 = not_on_arm32("Firecracker is built for 64-bit systems only")


def _unavailable() -> str:
    # A 32-bit system started with a 64-bit kernel says aarch64 below
    if why := _ARM32():
        return why
    # Firecracker releases are built for these only
    arch = platform.machine()
    return "" if arch in ARCHES else f"Firecracker has no release for {arch}"


FEATURE = register(Feature(
    id="microvm", name=N_("MicroVMs"), section=N_("Virtualization"), icon="fa fa-bolt",
    needs_device="/dev/kvm",
    description=N_("Lightweight Firecracker virtual machines that start in about a second, "
                   "with snapshots, backups and private networks."),
    packages=["dtach", "dnsmasq-base", "squashfs-tools", "e2fsprogs", "curl", "jq", "nftables"],
    install_recommends=False,
    post_install="microvm/post_install.yml",
    post_uninstall="microvm/post_uninstall.yml",
    hook_vars={"fc_version": FC_VERSION, "thothnas_bin": BIN_DIR},
    install_note=N_("Firecracker %(version)s itself is downloaded from its GitHub releases. "
                    "Running microVMs needs hardware virtualization (/dev/kvm)."),
    text_vars={"version": FC_VERSION},
    ready=_ready,
    in_use=_in_use,
    update_reason=_update_reason,
    unavailable=_unavailable,
))
guard_blueprint(microvm_bp, "microvm")


# --- Paths and names ---

def _storage() -> str:
    return svc.settings(PREFIX, DEFAULTS)["storage"].rstrip("/")


def _need_storage() -> str:
    storage = _storage()
    if not storage:
        raise ValueError(_("choose a storage folder on the Settings tab first"))
    return storage


def _vm_dir(name, storage=None) -> str:
    return f"{storage or _need_storage()}/vms/{name}"


def _image_ref(img) -> str:
    """The key a VM refers to its image by: name-arch, or name-arch-version."""
    parts = [img["name"], img["arch"]] + ([img["version"]] if img["version"] else [])
    return "-".join(parts)


def _image_desc(img) -> str:
    extra = f", {img['version']}" if img["version"] else ""
    return f"{img['name']} ({img['arch']}{extra})"


def _image_dir(ref, storage=None) -> str:
    return f"{storage or _need_storage()}/images/{ref}"


def _disk_path(disk, storage=None) -> str:
    """A data disk lives in its VM's folder, or under microvm-disks/<vm>/ in
    the folder chosen for it. Must match what the scripts are given."""
    if disk["folder"]:
        return f"{disk['folder'].rstrip('/')}/microvm-disks/{disk['vm_name']}/{disk['name']}.img"
    return f"{_vm_dir(disk['vm_name'], storage)}/disks/{disk['name']}.img"


def _unit(name) -> str:
    return f"tn-microvm@{name}.service"


def _nat_bridge(network) -> str:
    # Must match tn-microvm-ensure-nat-network
    return "mvm-nat-" + hashlib.md5(network.encode()).hexdigest()[:7]


def _mib(path):
    try:
        return -(-os.path.getsize(path) // 1048576)
    except OSError:
        return None


def _rows(conn, sql, *args):
    return [dict(r) for r in conn.execute(sql, args)]


def _vm_names():
    with get_db() as conn:
        return [r["name"] for r in conn.execute("SELECT name FROM microvm_vms")]


_get = get_row


# --- State ---

_STATE = {"active": "running", "activating": "starting", "deactivating": "stopping", "failed": "error"}


def _states(names) -> dict:
    """Each VM's state from its unit, in one systemctl call."""
    if not names:
        return {}
    r = subprocess.run(["systemctl", "show", "-p", "Id", "-p", "ActiveState", *map(_unit, names)],
                       capture_output=True, text=True)
    out, current = {}, {}
    for line in r.stdout.splitlines() + [""]:
        if not line.strip():
            if current.get("Id", "").startswith("tn-microvm@"):
                name = current["Id"][len("tn-microvm@"):-len(".service")]
                out[name] = _STATE.get(current.get("ActiveState"), "stopped")
            current = {}
        elif "=" in line:
            k, v = line.split("=", 1)
            current[k] = v
    return {n: out.get(n, "stopped") for n in names}


def _state(name) -> str:
    return _states([name])[name]


# A VM's state as the reply names it
STATE_WORDS = {"running": N_("running"), "starting": N_("starting"), "stopping": N_("stopping"),
               "stopped": N_("stopped"), "error": N_("error")}


def _state_word(state):
    return _(STATE_WORDS[state]) if state in STATE_WORDS else state


def _need_stopped(name, what):
    state = _state(name)
    # 'error' too: a force-stopped VM's unit ends up failed
    if state not in ("stopped", "error"):
        raise ValueError(_("VM '%(name)s' is %(state)s; stop it before %(what)s", name=name, state=_state_word(state), what=_(what)))


def _systemctl(*args):
    return subprocess.run(["systemctl", *args], capture_output=True, text=True)


def _force_stop(unit):
    """Stop a VM at once, without asking the guest. Only the unit's main
    process is killed: systemd then stops the rest and runs the clean-up
    (TAP device, API socket, jail) as usual. Killing the whole unit also
    caught those clean-up steps as systemd started them, and left the TAP
    device and a stale API socket behind."""
    _systemctl("kill", "--kill-whom=main", "--signal=SIGKILL", unit)


def _journal(unit, lines=20) -> str:
    return subprocess.run(["journalctl", "--no-pager", "-n", str(lines), "-u", unit],
                          capture_output=True, text=True).stdout


# --- Configuration for the scripts ---

def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=2)
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)


def _sync_conf():
    """Write every VM's and network's settings where the scripts read them,
    and drop files of ones that are gone."""
    storage = _storage()
    with get_db() as conn:
        vms = _rows(conn, "SELECT * FROM microvm_vms")
        nets = {n["name"]: n for n in _rows(conn, "SELECT * FROM microvm_networks")}
        images = {_image_ref(i): i for i in _rows(conn, "SELECT * FROM microvm_images")}
        disks = _rows(conn, "SELECT * FROM microvm_disks ORDER BY name")
    wanted = {"vms": set(), "networks": set()}
    for vm in vms:
        net = nets.get(vm["network"])
        img_dir = _image_dir(vm["image_ref"], storage) if storage and vm["image_ref"] in images else ""
        conf = {
            "name": vm["name"], "enabled": vm["enabled"], "vcpus": vm["vcpus"], "memory_mib": vm["memory_mib"],
            "mac": vm["mac"], "bootargs": vm["bootargs"], "jailer": vm["jailer"], "jail_uid": vm["jail_uid"],
            "shutdown_timeout": vm["shutdown_timeout"],
            "vm_dir": _vm_dir(vm["name"], storage) if storage else "",
            "image_ref": vm["image_ref"],
            "image": {"kernel_path": f"{img_dir}/vmlinux", "rootfs_path": f"{img_dir}/rootfs.ext4"} if img_dir else {},
            "network": {k: net[k] for k in ("name", "type", "bridge", "subnet", "dhcp")} if net else {},
            "disks": [{"name": d["name"], "path": _disk_path(d, storage) if (storage or d["folder"]) else "",
                       "readonly": d["readonly"], "backup": d["backup"], "fstype": d["fstype"]}
                      for d in disks if d["vm_name"] == vm["name"]],
        }
        _write_json(f"{CONF_DIR}/vms/{vm['name']}.json", conf)
        wanted["vms"].add(f"{vm['name']}.json")
    for net in nets.values():
        _write_json(f"{CONF_DIR}/networks/{net['name']}.json",
                    {k: net[k] for k in ("name", "type", "bridge", "subnet", "dhcp")})
        wanted["networks"].add(f"{net['name']}.json")
    for sub, names in wanted.items():
        folder = f"{CONF_DIR}/{sub}"
        for f in os.listdir(folder) if os.path.isdir(folder) else []:
            if f.endswith(".json") and f not in names:
                os.remove(os.path.join(folder, f))


def sync_conf():
    """At startup, so autostarted VMs find their settings even if the files
    were lost; a no-op without microVMs."""
    try:
        with get_db() as conn:
            if not conn.execute("SELECT 1 FROM microvm_vms UNION SELECT 1 FROM microvm_networks").fetchone():
                return
        _sync_conf()
    except Exception as e:
        logger.error("Writing the microVM settings failed: %s", e)


def _sync_autostart(vm):
    action = "enable" if vm["enabled"] and vm["autostart"] else "disable"
    _systemctl(action, _unit(vm["name"]))


def _bridges():
    """Bridges a host-bridge network can use. Docker's own (docker0,
    br-<12 hex>) are left out: Docker owns their firewall rules."""
    out = []
    for name in sorted(os.listdir("/sys/class/net")):
        if not os.path.isdir(f"/sys/class/net/{name}/bridge"):
            continue
        if name == "docker0" or re.match(r"^br-[0-9a-f]{12}$", name) or name.startswith("mvm-nat-"):
            continue
        out.append(name)
    return out


# --- Page and state ---

@microvm_bp.route("/")
@login_required
def index():
    return render_template("microvm/index.html")


def _snapshots(vm_name, storage=None):
    folder = f"{_vm_dir(vm_name, storage)}/snapshots"
    out = []
    for sid in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        try:
            with open(f"{folder}/{sid}/meta.json") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            continue
        meta["id"] = sid
        meta["warm"] = os.path.exists(f"{folder}/{sid}/vmstate")
        out.append(meta)
    return sorted(out, key=lambda m: m.get("created", ""), reverse=True)


@microvm_bp.route("/api/state")
@login_required
def state():
    storage = _storage()
    with get_db() as conn:
        vms = _rows(conn, "SELECT * FROM microvm_vms ORDER BY name")
        nets = _rows(conn, "SELECT * FROM microvm_networks ORDER BY name")
        images = _rows(conn, "SELECT * FROM microvm_images ORDER BY name, arch, version")
        disks = _rows(conn, "SELECT * FROM microvm_disks ORDER BY vm_name, name")
        jobs = _rows(conn, "SELECT * FROM microvm_jobs ORDER BY vm_name, path")
    states = _states([v["name"] for v in vms])
    descs = {_image_ref(i): _image_desc(i) for i in images}
    for img in images:
        img["ref"] = _image_ref(img)
        img["present"] = bool(storage) and os.path.exists(f"{_image_dir(img['ref'], storage)}/rootfs.ext4")
    for vm in vms:
        vm["state"] = states[vm["name"]]
        vm["image_desc"] = descs.get(vm["image_ref"], f"{vm['image_ref']} (deleted)")
        vm["disk_size_mib"] = _mib(f"{_vm_dir(vm['name'], storage)}/rootfs.ext4") if storage else None
        vm["data_disks"] = sum(1 for d in disks if d["vm_name"] == vm["name"])
        vm["snapshots"] = len(_snapshots(vm["name"], storage)) if storage else 0
        ip = ""
        if vm["state"] == "running":
            try:
                with open(f"{RUN_DIR}/{vm['name']}/ip") as f:
                    ip = f.read().strip()
            except OSError:
                pass
        vm["ip"] = ip
    for d in disks:
        d["path"] = _disk_path(d, storage) if (storage or d["folder"]) else ""
        d["actual_mib"] = _mib(d["path"]) if d["path"] else None
        d["state"] = states.get(d["vm_name"], "stopped")
    for n in nets:
        n["bridge_dev"] = _nat_bridge(n["name"]) if n["type"] == "nat" else n["bridge"]
    return jsonify({
        "settings": {"storage": storage},
        "firecracker": _fc_version(), "pinned": FC_VERSION,
        "kvm": os.path.exists("/dev/kvm"), "kvm_hint": hardware.kvm_hint(), "arch": platform.machine(),
        "vms": vms, "networks": nets, "images": images, "disks": disks, "jobs": jobs,
        "bridges": _bridges(), "catalog": CATALOG,
    })


@microvm_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    storage = str((request.get_json(silent=True) or {}).get("storage", "")).strip().rstrip("/")
    if not storage.startswith("/") or not os.path.isdir(storage):
        return jsonify({"error": _("choose an existing folder")}), 400
    if storage != _storage():
        running = [n for n, s in _states(_vm_names()).items() if s not in ("stopped", "error")]
        if running:
            return jsonify({"error": _("stop the running microVMs first (%(names)s)", names=', '.join(running))}), 409
    svc.save_settings(PREFIX, {"storage": storage})
    _sync_conf()
    return jsonify({"ok": True})


# --- Networks ---

def _network_values(d, existing=None) -> dict:
    v = {"name": str(d.get("name", "")).strip(), "type": d.get("type") or "nat",
         "bridge": str(d.get("bridge", "")).strip(), "subnet": str(d.get("subnet", "")).strip(),
         "dhcp": 1 if svc.flag(d.get("dhcp", True)) else 0, "notes": str(d.get("notes", "")).strip()}
    if existing and v["name"] != existing["name"]:
        raise ValueError(_("the name can only be set when a network is created"))
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: letters, numbers, dash and underscore, up to 32 characters"))
    if v["type"] == "nat":
        try:
            net = ipaddress.IPv4Network(v["subnet"], strict=True)
        except ValueError:
            raise ValueError(_("subnet: a network in CIDR notation, such as 172.30.0.0/24"))
        if net.prefixlen > 30:
            raise ValueError(_("the subnet is too small; use at most /30"))
        v["subnet"], v["bridge"] = str(net), ""
    elif v["type"] == "bridge":
        if v["bridge"] not in _bridges():
            raise ValueError(_("choose a bridge for a host bridge network"))
        v["subnet"], v["dhcp"] = "", 0
    else:
        raise ValueError(_("type is nat or bridge"))
    return v


def _sync_dhcp(net):
    """The DHCP server is started by the first VM on a network (see
    tn-microvm-run); this only follows setting changes for a network that
    is already up."""
    unit = f"tn-microvm-dhcp@{net['name']}.service"
    if net["type"] != "nat" or not net["dhcp"]:
        _systemctl("stop", unit)
    elif os.path.isdir(f"/sys/class/net/{_nat_bridge(net['name'])}"):
        _systemctl("restart", unit)


@microvm_bp.route("/api/networks", methods=["POST"])
@microvm_bp.route("/api/networks/<int:net_id>", methods=["PUT"])
@login_required
def save_network(net_id=None):
    existing = _get("microvm_networks", net_id) if net_id else None
    if net_id and not existing:
        return jsonify({"error": _("no such network")}), 404
    try:
        v = _network_values(request.get_json(silent=True) or {}, existing)
        # The bridge address and NAT rules are made once, when a VM starts,
        # so a changed type or subnet tears them down for the next start
        teardown = bool(existing and existing["type"] == "nat"
                        and (existing["type"], existing["subnet"]) != (v["type"], v["subnet"]))
        if teardown:
            with get_db() as conn:
                users = [r["name"] for r in conn.execute("SELECT name FROM microvm_vms WHERE network = ?",
                                                         (existing["name"],))]
            for name in users:
                _need_stopped(name, N_("changing its network's type or subnet"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        if existing:
            update_row(conn, "microvm_networks", net_id, v)
        else:
            if conn.execute("SELECT 1 FROM microvm_networks WHERE name = ?", (v["name"],)).fetchone():
                return jsonify({"error": _("a network named %(name)s already exists", name=v['name'])}), 400
            insert_row(conn, "microvm_networks", v)
    if teardown:
        subprocess.run([f"{BIN_DIR}/tn-microvm-teardown-nat-network", v["name"]], capture_output=True)
    _sync_conf()
    _sync_dhcp(v)
    return jsonify({"ok": True})


@microvm_bp.route("/api/networks/<int:net_id>", methods=["DELETE"])
@login_required
def delete_network(net_id):
    net = _get("microvm_networks", net_id)
    if not net:
        return jsonify({"error": _("no such network")}), 404
    with get_db() as conn:
        user = conn.execute("SELECT name FROM microvm_vms WHERE network = ?", (net["name"],)).fetchone()
    if user:
        return jsonify({"error": _("VM %(name)s still uses network %(network)s; change its network first", name=user['name'], network=net['name'])}), 409
    if net["type"] == "nat":
        subprocess.run([f"{BIN_DIR}/tn-microvm-teardown-nat-network", net["name"]], capture_output=True)
    with get_db() as conn:
        conn.execute("DELETE FROM microvm_networks WHERE id = ?", (net_id,))
    _sync_conf()
    return jsonify({"ok": True})


# --- VMs ---

def _int(d, key, default, lo, hi, label):
    try:
        n = int(d.get(key, default) if d.get(key, "") != "" else default)
    except (TypeError, ValueError):
        raise ValueError(_("%(label)s must be a number", label=_(label)))
    if not lo <= n <= hi:
        raise ValueError(_("%(label)s: %(low)s to %(high)s", label=_(label), low=lo, high=hi))
    return n


def _vm_values(d, existing=None) -> dict:
    v = {"name": str(d.get("name", "")).strip(),
         "enabled": 1 if svc.flag(d.get("enabled", True)) else 0,
         "autostart": 1 if svc.flag(d.get("autostart")) else 0,
         "vcpus": _int(d, "vcpus", 1, 1, 32, N_("vCPUs")),
         "memory_mib": _int(d, "memory_mib", 512, 128, 65536, N_("memory (MiB)")),
         "image_ref": str(d.get("image_ref", "")).strip(),
         "network": str(d.get("network", "")).strip(),
         "mac": str(d.get("mac", "")).strip().lower(),
         "bootargs": " ".join(str(d.get("bootargs") or "console=ttyS0 reboot=k panic=1 pci=off").split()),
         "jailer": 1 if svc.flag(d.get("jailer")) else 0,
         "shutdown_timeout": _int(d, "shutdown_timeout", 30, 0, 300, N_("shutdown timeout")),
         "notes": str(d.get("notes", "")).strip()}
    if existing:
        if v["name"] != existing["name"]:
            raise ValueError(_("the name can only be set when a VM is created"))
        if v["image_ref"] != existing["image_ref"]:
            raise ValueError(_("the image can only be set when a VM is created"))
        if v["jailer"] != existing["jailer"]:
            _need_stopped(existing["name"], N_("changing the jailer setting"))
    elif not NAME_RE.match(v["name"]):
        raise ValueError(_("name: letters, numbers, dash and underscore, up to 32 characters"))
    with get_db() as conn:
        if not existing and not any(_image_ref(i) == v["image_ref"]
                                    for i in _rows(conn, "SELECT * FROM microvm_images")):
            raise ValueError(_("choose an image (download one on the Images tab first)"))
        if not conn.execute("SELECT 1 FROM microvm_networks WHERE name = ?", (v["network"],)).fetchone():
            raise ValueError(_("choose a network (create one on the Networks tab first)"))
    if v["mac"] and not MAC_RE.match(v["mac"]):
        raise ValueError(_("MAC address looks like 02:fc:00:00:00:01"))
    if v["mac"] and int(v["mac"][:2], 16) & 1:
        raise ValueError(_("the MAC address must not be a multicast address (odd first byte)"))
    if len(v["bootargs"]) > 1024:
        raise ValueError(_("boot arguments are too long"))
    return v


@microvm_bp.route("/api/vms", methods=["POST"])
@microvm_bp.route("/api/vms/<int:vm_id>", methods=["PUT"])
@login_required
def save_vm(vm_id=None):
    existing = _get("microvm_vms", vm_id) if vm_id else None
    if vm_id and not existing:
        return jsonify({"error": _("no such VM")}), 404
    try:
        v = _vm_values(request.get_json(silent=True) or {}, existing)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        # Allocated once, never taken from the client
        v["jail_uid"] = existing["jail_uid"] if existing else 0
        if v["jailer"] and not v["jail_uid"]:
            top = conn.execute("SELECT MAX(jail_uid) FROM microvm_vms").fetchone()[0] or 0
            v["jail_uid"] = max(top, JAIL_UID_BASE - 1) + 1
        if existing:
            update_row(conn, "microvm_vms", vm_id, v)
        else:
            if conn.execute("SELECT 1 FROM microvm_vms WHERE name = ?", (v["name"],)).fetchone():
                return jsonify({"error": _("a VM named %(name)s already exists", name=v['name'])}), 400
            insert_row(conn, "microvm_vms", v)
    _sync_conf()
    _sync_autostart(v)
    return jsonify({"ok": True})


@microvm_bp.route("/api/vms/<int:vm_id>/<action>", methods=["POST"])
@login_required
def vm_action(vm_id, action):
    vm = _get("microvm_vms", vm_id)
    if not vm:
        return jsonify({"error": _("no such VM")}), 404
    unit = _unit(vm["name"])
    if action == "start":
        if not _storage():
            return jsonify({"error": _("choose a storage folder on the Settings tab first")}), 409
        if not os.path.exists("/dev/kvm"):
            return jsonify({"error": _("this machine has no /dev/kvm; turn on hardware virtualization")}), 409
        _systemctl("reset-failed", unit)
        if not _start(vm["name"]):
            return jsonify({"error": _("the VM did not start:") + "\n" + _journal(unit)}), 500
    # Not waited for: Stop gives the guest up to its shutdown timeout, which
    # can outlast the request. The list shows 'stopping' meanwhile.
    elif action in ("stop", "restart"):
        r = _systemctl(action, "--no-block", unit)
        if r.returncode:
            return jsonify({"error": r.stderr.strip() or f"{action} failed"}), 500
    elif action == "forcestop":
        _force_stop(unit)
    elif action in ("autostart-on", "autostart-off"):
        vm["autostart"] = 1 if action == "autostart-on" else 0
        with get_db() as conn:
            conn.execute("UPDATE microvm_vms SET autostart = ? WHERE id = ?", (vm["autostart"], vm_id))
        _sync_autostart(vm)
    else:
        return jsonify({"error": _("unknown action")}), 404
    return jsonify({"ok": True})


@microvm_bp.route("/api/vms/<int:vm_id>", methods=["DELETE"])
@login_required
def delete_vm(vm_id):
    """Deletes the VM with its folder (disk, snapshots), its data disks and
    its backup jobs. Backups elsewhere are kept."""
    vm = _get("microvm_vms", vm_id)
    if not vm:
        return jsonify({"error": _("no such VM")}), 404
    name, unit, storage = vm["name"], _unit(vm["name"]), _storage()
    # No point shutting down a guest that's being deleted
    _force_stop(unit)
    _systemctl("stop", unit)
    _systemctl("disable", unit)
    _systemctl("reset-failed", unit)
    for folder in (DHCP_RUN_DIR, NAT_IPS_DIR):
        for net in os.listdir(folder) if os.path.isdir(folder) else []:
            for path in (f"{folder}/{net}/hosts/{name}", f"{folder}/{net}/{name}"):
                if os.path.isfile(path):
                    os.remove(path)
    with get_db() as conn:
        disks = _rows(conn, "SELECT * FROM microvm_disks WHERE vm_name = ?", name)
    for d in disks:
        path = _disk_path(d, storage) if (storage or d["folder"]) else ""
        if path and os.path.isfile(path):
            os.remove(path)
    if storage and os.path.isdir(_vm_dir(name, storage)):
        shutil.rmtree(_vm_dir(name, storage))
    with get_db() as conn:
        conn.execute("DELETE FROM microvm_disks WHERE vm_name = ?", (name,))
        conn.execute("DELETE FROM microvm_jobs WHERE vm_name = ?", (name,))
        conn.execute("DELETE FROM microvm_vms WHERE id = ?", (vm_id,))
    _sync_conf()
    sync_cron()
    return jsonify({"ok": True})


def _tail(path, lines) -> str:
    return svc.tail(path, lines)


@microvm_bp.route("/api/vms/<int:vm_id>/details")
@login_required
def vm_details(vm_id):
    vm = _get("microvm_vms", vm_id)
    if not vm:
        return jsonify({"error": _("no such VM")}), 404
    status = _systemctl("status", "--no-pager", "--full", _unit(vm["name"])).stdout
    storage = _storage()
    console = _tail(f"{_vm_dir(vm['name'], storage)}/console.log", 200) if storage else ""
    return jsonify({"state": _state(vm["name"]), "status": status, "console": console,
                    "snapshots": _snapshots(vm["name"]) if storage else []})


def _resize_task(title, args, after=None):
    def job(task):
        rc = run_command(task, [f"{BIN_DIR}/tn-microvm-resize-disk", *args])
        if rc == 0 and after:
            after()
        return rc
    return task_response(start_task(title, job))


@microvm_bp.route("/api/vms/<int:vm_id>/resize", methods=["POST"])
@login_required
def resize_vm(vm_id):
    vm = _get("microvm_vms", vm_id)
    if not vm:
        return jsonify({"error": _("no such VM")}), 404
    try:
        _need_stopped(vm["name"], N_("resizing its disk"))
        current = _mib(f"{_vm_dir(vm['name'])}/rootfs.ext4")
        if current is None:
            raise ValueError(_("VM '%(name)s' has never been started; there is no disk to resize yet", name=vm['name']))
        size = _int(request.get_json(silent=True) or {}, "size_mib", 0, 128, 1048576, N_("new size (MiB)"))
        if size <= current:
            raise ValueError(_("the new size must be larger than the current %(size)s MiB; shrinking is not supported", size=current))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return _resize_task(f"Resize {vm['name']}", [vm["name"], str(size)])


# --- Data disks ---

@microvm_bp.route("/api/disks", methods=["POST"])
@login_required
def create_disk():
    d = request.get_json(silent=True) or {}
    v = {"vm_name": str(d.get("vm_name", "")), "name": str(d.get("name", "")).strip(),
         "folder": str(d.get("folder", "")).strip().rstrip("/"),
         "fstype": d.get("fstype") or "ext4", "readonly": 1 if svc.flag(d.get("readonly")) else 0,
         "backup": 1 if svc.flag(d.get("backup", True)) else 0, "notes": str(d.get("notes", "")).strip()}
    try:
        v["size_mib"] = _int(d, "size_mib", 1024, 1, 16777216, N_("size (MiB)"))
        if not DISK_NAME_RE.match(v["name"]):
            raise ValueError(_("name: letters, numbers, dash and underscore, up to 16 characters"))
        if v["name"] == "rootfs":
            raise ValueError(_("'rootfs' is reserved for the VM's own disk"))
        if v["fstype"] not in ("ext4", "none"):
            raise ValueError(_("filesystem is ext4 or none"))
        if v["folder"] and (not v["folder"].startswith("/") or not os.path.isdir(v["folder"])):
            raise ValueError(_("choose an existing folder, or leave it empty for the VM's own folder"))
        storage = _need_storage() if not v["folder"] else _storage()
        with get_db() as conn:
            if not conn.execute("SELECT 1 FROM microvm_vms WHERE name = ?", (v["vm_name"],)).fetchone():
                raise ValueError(_("choose a VM"))
            if conn.execute("SELECT 1 FROM microvm_disks WHERE vm_name = ? AND name = ?",
                            (v["vm_name"], v["name"])).fetchone():
                raise ValueError(_("VM %(vm)s already has a disk named %(name)s", vm=v['vm_name'], name=v['name']))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    path = _disk_path(v, storage)
    if os.path.exists(path):
        # Reattach an image left behind by an earlier "keep the file" delete
        v["size_mib"] = _mib(path)
    else:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Sparse, so it's quick and only written blocks take up space
        with open(path, "wb") as f:
            f.truncate(v["size_mib"] * 1048576)
        if v["fstype"] == "ext4":
            r = subprocess.run(["mkfs.ext4", "-q", "-F", "-L", v["name"], path], capture_output=True, text=True)
            if r.returncode:
                os.remove(path)
                return jsonify({"error": _("could not create the filesystem: %(error)s", error=r.stderr.strip())}), 500
    with get_db() as conn:
        insert_row(conn, "microvm_disks", v)
    _sync_conf()
    return jsonify({"ok": True})


@microvm_bp.route("/api/disks/<int:disk_id>", methods=["PUT"])
@login_required
def update_disk(disk_id):
    """Only how it's attached changes; the size changes through resize."""
    if not _get("microvm_disks", disk_id):
        return jsonify({"error": _("no such disk")}), 404
    d = request.get_json(silent=True) or {}
    with get_db() as conn:
        conn.execute("UPDATE microvm_disks SET readonly = ?, backup = ?, notes = ? WHERE id = ?",
                     (1 if svc.flag(d.get("readonly")) else 0, 1 if svc.flag(d.get("backup")) else 0,
                      str(d.get("notes", "")).strip(), disk_id))
    _sync_conf()
    return jsonify({"ok": True})


@microvm_bp.route("/api/disks/<int:disk_id>", methods=["DELETE"])
@login_required
def delete_disk(disk_id):
    disk = _get("microvm_disks", disk_id)
    if not disk:
        return jsonify({"error": _("no such disk")}), 404
    try:
        _need_stopped(disk["vm_name"], N_("removing a disk"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 409
    if request.args.get("file") == "1":
        path = _disk_path(disk) if (disk["folder"] or _storage()) else ""
        if path and os.path.isfile(path):
            os.remove(path)
    with get_db() as conn:
        conn.execute("DELETE FROM microvm_disks WHERE id = ?", (disk_id,))
    _sync_conf()
    return jsonify({"ok": True})


@microvm_bp.route("/api/disks/<int:disk_id>/resize", methods=["POST"])
@login_required
def resize_disk(disk_id):
    disk = _get("microvm_disks", disk_id)
    if not disk:
        return jsonify({"error": _("no such disk")}), 404
    try:
        _need_stopped(disk["vm_name"], N_("resizing its disks"))
        current = _mib(_disk_path(disk))
        if current is None:
            raise ValueError(_("the disk image %(path)s is missing", path=_disk_path(disk)))
        size = _int(request.get_json(silent=True) or {}, "size_mib", 0, 1, 16777216, N_("new size (MiB)"))
        if size <= current:
            raise ValueError(_("the new size must be larger than the current %(size)s MiB; shrinking is not supported", size=current))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    def after():
        with get_db() as conn:
            conn.execute("UPDATE microvm_disks SET size_mib = ? WHERE id = ?", (size, disk_id))
    return _resize_task(f"Resize disk {disk['name']} of {disk['vm_name']}",
                        [disk["vm_name"], str(size), disk["name"]], after)


# --- Images ---

@microvm_bp.route("/api/images", methods=["POST"])
@login_required
def download_image():
    """From the catalog ({catalog: index}) or from URLs."""
    d = request.get_json(silent=True) or {}
    if d.get("catalog") not in (None, ""):
        try:
            d = CATALOG[int(d["catalog"])]
        except (TypeError, ValueError, IndexError):
            return jsonify({"error": _("no such catalog entry")}), 404
    img = {"name": str(d.get("name", "")).strip(), "arch": str(d.get("arch", "")).strip(),
           "version": str(d.get("version", "")).strip()}
    kernel_url, rootfs_url = str(d.get("kernel_url", "")).strip(), str(d.get("rootfs_url", "")).strip()
    try:
        storage = _need_storage()
        if not IMAGE_NAME_RE.match(img["name"]):
            raise ValueError(_("name: letters, numbers, dot, dash and underscore"))
        if img["arch"] not in ARCHES:
            raise ValueError(_("architecture is x86_64 or aarch64"))
        if not VERSION_RE.match(img["version"]):
            raise ValueError(_("version: letters, numbers, dot, dash and underscore"))
        if not URL_RE.match(kernel_url) or not URL_RE.match(rootfs_url):
            raise ValueError(_("enter the kernel and root filesystem as http(s) URLs"))
        with get_db() as conn:
            if conn.execute("SELECT 1 FROM microvm_images WHERE name = ? AND arch = ? AND version = ?",
                            (img["name"], img["arch"], img["version"])).fetchone():
                raise ValueError(_("an image %(name)s already exists", name=_image_ref(img)))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    ref = _image_ref(img)
    dest = _image_dir(ref, storage)
    sums = [d["kernel_sha256"], d["rootfs_sha256"]] if d in CATALOG else []

    def job(task):
        rc = run_command(task, [f"{BIN_DIR}/tn-microvm-image-download", dest, kernel_url, rootfs_url, *sums])
        if rc:
            return rc
        size = sum(os.path.getsize(f"{dest}/{f}") for f in ("vmlinux", "rootfs.ext4"))
        with get_db() as conn:
            conn.execute("INSERT OR REPLACE INTO microvm_images (name, arch, version, source_url, size_bytes, imported) "
                         "VALUES (?, ?, ?, ?, ?, ?)", (img["name"], img["arch"], img["version"], rootfs_url, size,
                                                       datetime.now().isoformat(timespec="seconds")))
        _sync_conf()
        return 0
    return task_response(start_task(f"Download image {ref}", job))


@microvm_bp.route("/api/images/<int:img_id>", methods=["DELETE"])
@login_required
def delete_image(img_id):
    img = _get("microvm_images", img_id)
    if not img:
        return jsonify({"error": _("no such image")}), 404
    ref, storage = _image_ref(img), _storage()
    # A VM copies the image on its first boot; only one that hasn't booted
    # yet still needs it
    with get_db() as conn:
        users = [r["name"] for r in conn.execute("SELECT name FROM microvm_vms WHERE image_ref = ?", (ref,))]
    for name in users:
        if not storage or not (os.path.exists(f"{_vm_dir(name, storage)}/vmlinux")
                               and os.path.exists(f"{_vm_dir(name, storage)}/rootfs.ext4")):
            return jsonify({"error": _("VM %(name)s hasn't started yet and still needs image %(image)s", name=name, image=ref)}), 409
    if storage and os.path.isdir(_image_dir(ref, storage)):
        shutil.rmtree(_image_dir(ref, storage))
    with get_db() as conn:
        conn.execute("DELETE FROM microvm_images WHERE id = ?", (img_id,))
    _sync_conf()
    return jsonify({"ok": True})


# --- Snapshots (in the VM's folder, snapshots/<id>/ with a meta.json) ---

def _vm_or_404(vm_id):
    vm = _get("microvm_vms", vm_id)
    return vm, (None if vm else (jsonify({"error": _("no such VM")}), 404))


def _start(name) -> bool:
    """Start a VM and say whether it stayed up. The unit counts as started
    as soon as the run script is, so give it a moment to fail on a missing
    image or network. "stopped" counts as failed too: dtach quitting at
    start exits 1, which the unit takes as a normal stop."""
    if _systemctl("start", _unit(name)).returncode:
        return False
    time.sleep(1.5)
    return _state(name) not in ("error", "stopped")


def _start_after_restore(task, name) -> int:
    if not _start(name):
        task.write(f"The VM did not start after the restore:\n{_journal(_unit(name))}")
        return 1
    task.write(f"{name} started.\n")
    return 0


@microvm_bp.route("/api/vms/<int:vm_id>/snapshots", methods=["POST"])
@login_required
def create_snapshot(vm_id):
    vm, err = _vm_or_404(vm_id)
    if err:
        return err
    d = request.get_json(silent=True) or {}
    name, notes = str(d.get("name", "")).strip()[:100], str(d.get("notes", "")).strip()
    try:
        folder = _vm_dir(vm["name"])
        state = _state(vm["name"])
        if state not in ("running", "stopped", "error"):
            raise ValueError(_("VM '%(name)s' is %(state)s; wait until it's running or stopped", name=vm['name'], state=_state_word(state)))
        if not os.path.exists(f"{folder}/rootfs.ext4"):
            raise ValueError(_("VM '%(name)s' has never been started; there is nothing to snapshot yet", name=vm['name']))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    snap_dir = f"{folder}/snapshots/{secrets.token_hex(8)}"

    def job(task):
        rc = run_command(task, [f"{BIN_DIR}/tn-microvm-snapshot-create", vm["name"], snap_dir])
        if rc:
            shutil.rmtree(snap_dir, ignore_errors=True)
            return rc
        size = sum(os.path.getsize(os.path.join(snap_dir, f)) for f in os.listdir(snap_dir))
        with open(f"{snap_dir}/meta.json", "w") as f:
            json.dump({"name": name, "notes": notes, "size_bytes": size,
                       "created": datetime.now().isoformat(timespec="seconds")}, f)
        return 0
    return task_response(start_task(f"Snapshot {vm['name']}", job))


def _snap_dir(vm, sid):
    if not SNAP_ID_RE.match(sid):
        raise ValueError(_("no such snapshot"))
    path = f"{_vm_dir(vm['name'])}/snapshots/{sid}"
    if not os.path.isdir(path):
        raise ValueError(_("no such snapshot"))
    return path


@microvm_bp.route("/api/vms/<int:vm_id>/snapshots/<sid>/restore", methods=["POST"])
@login_required
def restore_snapshot(vm_id, sid):
    vm, err = _vm_or_404(vm_id)
    if err:
        return err
    try:
        path = _snap_dir(vm, sid)
    except ValueError as e:
        return jsonify({"error": str(e)}), 404

    def job(task):
        task.write(f"Stopping {vm['name']} ...\n")
        _systemctl("stop", _unit(vm["name"]))
        rc = run_command(task, [f"{BIN_DIR}/tn-microvm-snapshot-restore", vm["name"], path])
        return rc or _start_after_restore(task, vm["name"])
    return task_response(start_task(f"Restore snapshot of {vm['name']}", job))


@microvm_bp.route("/api/vms/<int:vm_id>/snapshots/<sid>", methods=["DELETE"])
@login_required
def delete_snapshot(vm_id, sid):
    vm, err = _vm_or_404(vm_id)
    if err:
        return err
    try:
        shutil.rmtree(_snap_dir(vm, sid))
    except ValueError as e:
        return jsonify({"error": str(e)}), 404
    return jsonify({"ok": True})


@microvm_bp.route("/api/vms/<int:vm_id>/snapshots", methods=["DELETE"])
@login_required
def delete_all_snapshots(vm_id):
    vm, err = _vm_or_404(vm_id)
    if err:
        return err
    if _storage():
        shutil.rmtree(f"{_vm_dir(vm['name'])}/snapshots", ignore_errors=True)
    return jsonify({"ok": True})


# --- Backups (anywhere; one BACKUP_LIST row per restore point) ---

def _backup_rows():
    rows = []
    try:
        with open(BACKUP_LIST) as f:
            lines = f.read().splitlines()
    except OSError:
        return rows
    for line in lines:
        parts = line.split(",")
        if len(parts) < 5 or not UUID_RE.match(parts[0]):
            continue
        row = dict(zip(("uuid", "path", "vm_name", "date", "size"), parts[:5]))
        row["dir"] = f"{row['path'].rstrip('/')}/{row['vm_name']}/{row['date']}"
        rows.append(row)
    return rows


def _backup_row(uuid):
    return next((r for r in _backup_rows() if r["uuid"] == uuid), None) if UUID_RE.match(uuid) else None


@microvm_bp.route("/api/backups")
@login_required
def list_backups():
    out = []
    for row in _backup_rows():
        meta = {}
        try:
            with open(f"{row['dir']}/meta.json") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            pass
        # From the files now rather than the stored size, which can go stale
        files = [os.path.join(row["dir"], f) for f in os.listdir(row["dir"])] if os.path.isdir(row["dir"]) else []
        size = sum(os.path.getsize(f) for f in files if os.path.isfile(f))
        out.append({**row, "name": meta.get("name", ""), "notes": meta.get("notes", ""),
                    "warm": bool(meta.get("warm")), "size": size if files else int(row["size"] or 0),
                    "present": bool(files)})
    return jsonify(sorted(out, key=lambda r: (r["vm_name"], r["date"]), reverse=True))


def _backup_dest(path) -> str:
    path = str(path or "").strip()
    # Commas and line breaks would break the list file's rows
    if not path.startswith("/") or any(c in path for c in ",\r\n") or not os.path.isdir(path):
        raise ValueError(_("choose an existing backup folder (no commas in its path)"))
    if svc.backup_dest_error(path):
        raise ValueError(svc.backup_dest_error(path))
    return path


def backup_cmd(vm_name, path, keep=0, name="", notes="", email="", comment="") -> list:
    """tn-microvm-backup's command line (the page and scheduled jobs)."""
    cmd = [f"{BIN_DIR}/tn-microvm-backup", "-v", vm_name, "-d", path]
    if keep:
        cmd += ["-k", str(keep)]
    if name:
        cmd += ["-n", name]
    if notes:
        cmd += ["-N", notes]
    if email in ("onerror", "always"):
        cmd += ["-e", email]
        if comment:
            cmd += ["-C", comment]
    return cmd


@microvm_bp.route("/api/vms/<int:vm_id>/backup", methods=["POST"])
@login_required
def backup_now(vm_id):
    vm, err = _vm_or_404(vm_id)
    if err:
        return err
    d = request.get_json(silent=True) or {}
    try:
        path = _backup_dest(d.get("path"))
        keep = _int(d, "keep", 0, 0, 65535, N_("backups to keep"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    cmd = backup_cmd(vm["name"], path, keep, str(d.get("name", "")).strip()[:100],
                     " ".join(str(d.get("notes", "")).split()))
    return task_response(start_task(f"Back up {vm['name']}", lambda task: run_command(task, cmd)))


@microvm_bp.route("/api/backups/<uuid>/restore", methods=["POST"])
@login_required
def restore_backup(uuid):
    row = _backup_row(uuid)
    if not row or not os.path.isdir(row["dir"]):
        return jsonify({"error": _("no such backup")}), 404
    vm, err = _vm_or_404((request.get_json(silent=True) or {}).get("vm_id"))
    if err:
        return err
    args = [vm["name"], row["dir"]]
    # A warm backup's device state names its own VM's disk files and TAP
    # device, so onto any other VM it can only be restored cold
    if row["vm_name"] != vm["name"]:
        args.append("--cold")

    def job(task):
        task.write(f"Stopping {vm['name']} ...\n")
        _systemctl("stop", _unit(vm["name"]))
        rc = run_command(task, [f"{BIN_DIR}/tn-microvm-snapshot-restore", *args])
        return rc or _start_after_restore(task, vm["name"])
    return task_response(start_task(f"Restore backup onto {vm['name']}", job))


@microvm_bp.route("/api/backups/<uuid>", methods=["DELETE"])
@login_required
def delete_backup(uuid):
    row = _backup_row(uuid)
    if not row:
        return jsonify({"error": _("no such backup")}), 404
    if os.path.isdir(row["dir"]):
        shutil.rmtree(row["dir"])
    with open(BACKUP_LIST) as f:
        lines = f.read().splitlines()
    with open(BACKUP_LIST + ".tmp", "w") as f:
        f.writelines(line + "\n" for line in lines if not line.startswith(uuid + ","))
    os.replace(BACKUP_LIST + ".tmp", BACKUP_LIST)
    return jsonify({"ok": True})


@microvm_bp.route("/api/backups/sync", methods=["POST"])
@login_required
def sync_backups():
    return task_response(start_task("Check the backup list", lambda task: run_command(
        task, [f"{BIN_DIR}/tn-microvm-sync-backups-list"])))


# --- Scheduled backup jobs ---

def _job_values(d) -> dict:
    v = {"vm_name": str(d.get("vm_name", "")), "path": _backup_dest(d.get("path")),
         "keep": _int(d, "keep", 0, 0, 65535, N_("backups to keep")),
         "enabled": 1 if svc.flag(d.get("enabled", True)) else 0, "cron": str(d.get("cron", "")).strip(),
         "email": d.get("email") or "", "comment": " ".join(str(d.get("comment", "")).split())}
    with get_db() as conn:
        if not conn.execute("SELECT 1 FROM microvm_vms WHERE name = ?", (v["vm_name"],)).fetchone():
            raise ValueError(_("choose a VM"))
    if not valid_cron(v["cron"]):
        raise ValueError(_("the schedule is not a valid cron expression"))
    if v["email"] not in ("", "onerror", "always"):
        raise ValueError(_("email is empty, onerror or always"))
    return v


@microvm_bp.route("/api/jobs", methods=["POST"])
@microvm_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def save_job(job_id=None):
    if job_id and not _get("microvm_jobs", job_id):
        return jsonify({"error": _("no such job")}), 404
    try:
        v = _job_values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("microvm_jobs", job_id or None, v) is None:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    sync_cron()
    return jsonify({"ok": True})


@microvm_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM microvm_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


def job_cmd(job) -> list:
    return backup_cmd(job["vm_name"], job["path"], job["keep"], email=job["email"],
                      comment=job["comment"])


@microvm_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
def run_job(job_id):
    job = _get("microvm_jobs", job_id)
    if not job:
        return jsonify({"error": _("no such job")}), 404
    return task_response(start_task(f"Back up {job['vm_name']}", lambda task: run_command(task, job_cmd(job))))


def cron_jobs():
    """(cron, job id) of the enabled backup jobs, for sync_cron()."""
    with get_db() as conn:
        rows = conn.execute("SELECT id, cron FROM microvm_jobs WHERE enabled = 1 AND cron != ''").fetchall()
    return [(r["cron"], r["id"]) for r in rows if valid_cron(r["cron"])]


def run_scheduled(job_id, write) -> int:
    job = _get("microvm_jobs", job_id)
    if not job:
        write(f"MicroVM backup job {job_id} not found\n")
        return 1
    cmd = job_cmd(job)
    write(f"$ {' '.join(cmd)}\n")
    return subprocess.run(cmd).returncode


# --- Console (the Terminal page attaches to it) ---

def running_consoles() -> list:
    """Names of VMs with a live console, for the Terminal page."""
    if not os.path.isdir(RUN_DIR):
        return []
    return sorted(n for n in os.listdir(RUN_DIR)
                  if NAME_RE.match(n) and os.path.exists(f"{RUN_DIR}/{n}/console.dtach"))


def console_cmd(name) -> list:
    if not NAME_RE.match(name):
        raise ValueError(_("bad VM name"))
    return [f"{BIN_DIR}/tn-microvm-console", name]

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    _sync_conf()
    with get_db() as conn:
        vms = _rows(conn, "SELECT * FROM microvm_vms ORDER BY name")
    rc = 0
    for vm in vms:
        _sync_autostart(vm)
        # VMs set to start at boot start now; the rest stay stopped
        if vm["enabled"] and vm["autostart"] and _storage() and _state(vm["name"]) != "running":
            if _start(vm["name"]):
                write(f"Started {vm['name']}\n")
            else:
                write(f"{vm['name']} did not start:\n{_journal(_unit(vm['name']))}\n")
                rc = 1
    return rc


register_apply("microvm", restore_apply, "services", feature='microvm')

# Folders this section uses (svc.path_users)
svc.register_paths("MicroVMs", "/microvm/", svc.paths_query("SELECT 'disk ' || name || ' of ' || vm_name, folder FROM microvm_disks"))
svc.register_backup_dests("MicroVMs", "/microvm/", svc.paths_query("SELECT 'backup job of ' || vm_name, path FROM microvm_jobs"))
svc.register_paths("MicroVMs", "/microvm/",
                   svc.paths_setting(lambda: svc.settings(PREFIX, DEFAULTS), {"storage": "storage folder"}, PREFIX))
