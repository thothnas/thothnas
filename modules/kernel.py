#!/usr/bin/env python3
"""Kernel module: boot kernel selection, Proxmox/Debian kernels, boot tools.

amd64 only: on other architectures the page is hidden and its routes 404.

The boot default is one of: a pinned GRUB entry (grub-set-default, with
GRUB_DEFAULT=saved), a kernel family (bin/tn-kernelfamily: the newest kernel
of a series moved to the top of the menu), or GRUB's own default, the first
entry. Boot once uses grub-reboot. Menu entries are read from grub.cfg,
which needs GRUB_DISABLE_SUBMENU=y to list every kernel at the top level.

Removing kernels purges only what the removal itself makes unneeded (the
same before/after autoremove comparison features use), and refuses when a
feature's metapackage would go with it, e.g. a DKMS ZFS install that
depends on the headers being removed.
"""

import glob
import json
import logging
import os
import re

from flask import Blueprint, abort, jsonify, render_template, request

from auth import login_required
from modules import svc
from ansible_runner import run_playbook
from i18n import gettext as _
from features import BIN_DIR, FEATURES, META_PREFIX, _autoremove_set, feature_status, update_in_task
from tasks import start_task, run_command, task_response

logger = logging.getLogger(__name__)
kernel_bp = Blueprint("kernel", __name__)

GRUB_CFG = "/boot/grub/grub.cfg"
GRUB_DEFAULT_FILE = "/etc/default/grub"
FAMILY_TOOL = os.path.join(BIN_DIR, "tn-kernelfamily")
ISO_TOOL = os.path.join(BIN_DIR, "tn-installiso")
WRITE_TOOL = os.path.join(BIN_DIR, "tn-writeiso")
FAMILY_RE = re.compile(r"^(pve|debian)(?:-(\d+\.\d+))?$")
SERIES_RE = re.compile(r"^\d+\.\d+$")
ISO_TOOLS = ("clonezilla", "finnix", "gpartedlive", "sysresccd")
# Used when the Proxmox repository isn't configured yet to ask it
DEFAULT_SERIES = ["6.14", "6.17", "7.0", "7.3"]
KERNEL_PKG_RE = re.compile(r"^(linux-image|linux-headers|linux-base|proxmox-kernel|proxmox-headers|pve-kernel|pve-headers)")
# Partitions on a disk that make it storage in use, never an ISO target
# Dpkg::Use-Pty=0: no "(Reading database ... 5%" progress lines in task output
APT_GET = ["apt-get", "-o", "Dpkg::Use-Pty=0"]
IN_USE_FSTYPES = {"zfs_member", "linux_raid_member", "LVM2_member", "crypto_LUKS", "bcache"}


def _run(*cmd, timeout=30):
    return svc.capture(cmd, timeout=timeout, env={**os.environ, "LC_ALL": "C"})


def _arch():
    rc, out, _x = _run("dpkg", "--print-architecture")
    return out.strip() if rc == 0 else ""


AMD64 = _arch() == "amd64"


@kernel_bp.app_context_processor
def inject_kernel():
    return {"kernel_available": AMD64}


@kernel_bp.before_request
def amd64_only():
    if not AMD64:
        abort(404)


# --- GRUB state ---

def _grub_entries() -> list:
    """Top-level menu entries of grub.cfg: title, entry id and kernel version."""
    try:
        with open(GRUB_CFG) as f:
            lines = f.readlines()
    except OSError:
        return []
    outer = re.compile(r"""^\s*menuentry\s+(["'])(?P<title>.*?)\1(?:.*?\$menuentry_id_option\s+(["'])(?P<id>.*?)\3)?\s*\{""")
    entries = []
    for line in lines:
        m = outer.match(line.strip())
        if not m or not m.group("title"):
            continue
        km = re.search(r"\bLinux\s+(\d+(?:\.\d+)+(?:[^\s'\")]+)?)", m.group("title"))
        entries.append({"title": m.group("title"), "entry_id": m.group("id"),
                        "kernel": km.group(1) if km else None})
    return entries


def _grubenv(key):
    rc, out, _x = _run("grub-editenv", "list")
    if rc != 0:
        return None
    for line in out.splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return None


def _grub_default():
    try:
        with open(GRUB_DEFAULT_FILE) as f:
            values = re.findall(r"^GRUB_DEFAULT\s*=\s*(.*)$", f.read(), re.M)
    except OSError:
        return None
    # The last assignment wins, as when the file is sourced
    return values[-1].strip().strip("\"'") if values else None


def _set_grub_default(value) -> bool:
    """Set GRUB_DEFAULT; True when the file changed."""
    with open(GRUB_DEFAULT_FILE) as f:
        content = f.read()
    if re.search(r"^GRUB_DEFAULT\s*=", content, re.M):
        new = re.sub(r"^GRUB_DEFAULT\s*=.*$", f"GRUB_DEFAULT={value}", content, flags=re.M)
    else:
        new = content.rstrip("\n") + f"\nGRUB_DEFAULT={value}\n"
    if new == content:
        return False
    with open(GRUB_DEFAULT_FILE, "w") as f:
        f.write(new)
    return True


def _family():
    rc, out, _x = _run(FAMILY_TOOL, "get")
    return (out.strip() or None) if rc == 0 else None


def _unset_family() -> bool:
    if _family() is None:
        return False
    _run(FAMILY_TOOL, "unset")
    return True


def _family_label(family, english=False):
    m = FAMILY_RE.match(family or "")
    if not m:
        return family
    label = "Proxmox" if m.group(1) == "pve" else "Debian"
    if m.group(2):
        return f"{label} {m.group(2)}"
    return f"{label} (latest)" if english else _("%(name)s (latest)", name=label)


def _family_reason(family):
    reason = _("Family: %(family)s", family=_family_label(family))
    m = FAMILY_RE.match(family)
    if not m or not m.group(2):
        return reason
    rc, out, _err = _run(FAMILY_TOOL, "resolve", family)
    kver = os.path.basename(out.strip()).removeprefix("vmlinuz-") if rc == 0 else ""
    if not kver.startswith(m.group(2) + "."):
        reason = _("Family: %(family)s → fallback %(fallback)s", family=_family_label(family),
                   fallback=_family_label(m.group(1)))
    return reason


def _families() -> list:
    series = {"pve": set(), "debian": set()}
    for path in glob.glob("/boot/vmlinuz-*"):
        kver = os.path.basename(path).removeprefix("vmlinuz-")
        if re.search(r"\.(old|dpkg-.*)$", kver):
            continue
        m = re.match(r"^(\d+\.\d+)\.", kver)
        if m:
            series["pve" if kver.endswith("-pve") else "debian"].add(m.group(1))
    out = []
    for distro in ("pve", "debian"):
        if not series[distro]:
            continue
        ordered = sorted(series[distro], key=lambda v: [int(x) for x in v.split(".")], reverse=True)
        for fid in [distro] + [f"{distro}-{v}" for v in ordered]:
            out.append({"id": fid, "name": _family_label(fid)})
    return out


def _ensure_no_submenu(task=None):
    """Kernels in a GRUB submenu can't be listed or picked from grub.cfg."""
    if task:
        return run_command(task, [ISO_TOOL, "disablesubmenu"])
    _run(ISO_TOOL, "disablesubmenu", timeout=120)
    return 0


def _update_grub(task):
    return run_command(task, ["update-grub"])


def _unset_default(task=None):
    """Boot GRUB's first entry again: no family, pin or boot-once entry."""
    changed = _unset_family()
    changed = _set_grub_default(0) or changed
    rc = 0
    if changed:
        if task:
            rc = _update_grub(task)
        else:
            rc = _run("update-grub", timeout=300)[0]
    _run("grub-editenv", "/boot/grub/grubenv", "unset", "saved_entry", "next_entry")
    return rc


def _kernel_list() -> dict:
    entries = _grub_entries()
    saved = _grubenv("saved_entry")
    next_entry = _grubenv("next_entry")
    running = os.uname().release
    family = _family()
    grub_default = _grub_default()

    # GRUB boots the first entry when the saved entry no longer exists
    saved_set = bool(saved) and saved != "saved"
    saved_valid = saved_set and any(saved in (e["entry_id"], e["title"]) for e in entries)
    if saved_valid:
        default_reason = _("Set boot")
    elif family:
        default_reason = _family_reason(family)
    elif saved_set:
        default_reason = _("GRUB fallback (set boot kernel missing)")
    elif grub_default in ("0", "saved"):
        default_reason = _("GRUB fallback (first entry)")
    else:
        default_reason = f"GRUB_DEFAULT={grub_default or ''}"

    kernels, found_default = [], False
    for e in entries:
        title, kver = e["title"], e["kernel"]
        if saved_valid:
            is_default = saved in (e["entry_id"], title)
        elif family or saved_set or grub_default in ("0", "saved"):
            is_default = not found_default
        else:
            is_default = not found_default and bool(kver) and running.startswith(kver)
        found_default = found_default or is_default
        kfamily = ""
        m = re.match(r"^(\d+\.\d+)\.", kver or "")
        if m:
            kfamily = f"{'Proxmox' if kver.endswith('-pve') else 'Debian'} {m.group(1)}"
        kernels.append({
            "title": title,
            "kernel": kver,
            "family": kfamily,
            "entry_id": e["entry_id"],
            "default": is_default,
            "reason": default_reason if is_default else "",
            "next": bool(next_entry) and next_entry in (e["entry_id"], title),
            "running": bool(kver) and kver == running,
            "removable": bool(kver) and ", with Linux " in title and "recovery mode" not in title
                         and not is_default and kver != running,
        })
    return {"kernels": kernels, "running": running, "family": family,
            "family_label": _family_label(family) if family else "",
            "families": _families(), "grub": bool(entries) or os.path.exists(GRUB_CFG)}


# --- Package removal with the feature guard ---

def _sim_set(*args) -> set:
    rc, out, err = _run("apt-get", "-s", *args, timeout=120)
    if rc != 0:
        raise RuntimeError((err or out).strip() or "apt-get simulation failed")
    return {l.split()[1] for l in out.splitlines() if l.startswith(("Remv ", "Purg "))}


def _purge_plan(packages) -> dict:
    """What purging packages removes, minus what was already orphaned.

    A feature whose metapackage would go with them is either updated first,
    when it has an update reason (ZFS on DKMS once a kernel with its own zfs
    module runs: the update drops zfs-dkms and the headers), or blocks the
    removal. Updated features' metapackages stay, so they're left out of the
    list shown.
    """
    # An old kernel is often already autoremovable itself (a newer one took
    # over linux-image-amd64), so what was asked for is never subtracted.
    before = _autoremove_set()
    sim = _sim_set("--autoremove", "purge", *packages)
    plan = sorted((sim - before) | (sim & set(packages)))
    update_first, blocked = [], []
    for fid in (p.removeprefix(META_PREFIX) for p in plan if p.startswith(META_PREFIX)):
        feature = FEATURES.get(fid)
        reason = feature_status(feature, refresh=True)["reason"] if feature else ""
        (update_first if reason else blocked).append(fid)
    shown = [p for p in plan if p.removeprefix(META_PREFIX) not in update_first or not p.startswith(META_PREFIX)]
    return {"packages": shown, "update_first": [FEATURES[f].text("name") for f in update_first],
            "_update_ids": update_first, "blocked_features": blocked}


def _plan_error(plan):
    if plan["blocked_features"]:
        names = ", ".join(plan["blocked_features"])
        return _("this would also remove the %(names)s feature, which depends on these packages. Update or "
                 "uninstall it on the Features page first.", names=names)
    if not plan["packages"]:
        return _("apt would not remove any packages.")
    return None


def _plan_json(plan):
    return {k: v for k, v in plan.items() if not k.startswith("_")} | {"error": _plan_error(plan)}


def _purge_job(title, packages, after=None):
    """Update the features that need it, purge packages (planned here, not
    trusted from the page), update GRUB, then run after(task) if given."""
    def job(task):
        plan = _purge_plan(packages)
        if not _plan_error(plan) and plan["_update_ids"]:
            for fid in plan["_update_ids"]:
                rc = update_in_task(FEATURES[fid], task)
                if rc:
                    task.write(f"\nUpdating {FEATURES[fid].name} failed, so nothing was removed.\n")
                    return rc
            # The updated metapackages no longer depend on these packages
            plan = _purge_plan(packages)
            if plan["_update_ids"]:
                task.write(f"Refusing: {', '.join(plan['update_first'])} still depends on these packages.\n")
                return 1
        err = _plan_error(plan)
        if err:
            task.write(f"Refusing: {err}\n")
            return 1
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        rc = run_command(task, [*APT_GET, "--yes", "purge", *plan["packages"]], env=env)
        rc = rc or _update_grub(task)
        return rc or (after(task) if after else 0)
    return task_response(start_task(title, job))


# A kernel's release as uname shows it: 6.12.48-amd64, 6.8.12-4-pve
KVER_RE = re.compile(r"\d+\.\d+(\.\d+)?[A-Za-z0-9.+~-]*")


def _kernel_packages(kver) -> list:
    """The installed packages of one kernel. The release is a whole part of
    the name (linux-image-<kver>, proxmox-kernel-<kver>-signed), so "6"
    doesn't take every kernel, nor linux-image-amd64 with it."""
    if not KVER_RE.fullmatch(kver or ""):
        return []
    whole = re.compile(rf"(?:^|-){re.escape(kver)}(?:-|$)")
    rc, out, _x = _run("dpkg", "--get-selections")
    pkgs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == "install" and KERNEL_PKG_RE.match(parts[0]) and whole.search(parts[0]):
            pkgs.append(parts[0])
    return sorted(set(pkgs))


def _non_proxmox_packages() -> list:
    rc, out, _x = _run("dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\n", "linux-image-*", "linux-headers-*")
    return sorted(l.split("\t")[0] for l in out.splitlines() if l.split("\t")[-1].startswith("ii"))


# --- Page ---

@kernel_bp.route("/")
@login_required
def index():
    return render_template("kernel/index.html")


@kernel_bp.route("/api/kernels")
@login_required
def list_kernels():
    return jsonify(_kernel_list())


@kernel_bp.route("/api/boot", methods=["POST"])
@login_required
def set_boot():
    """Pin a menu entry as the default, or boot it once (grub-reboot)."""
    d = request.get_json(silent=True) or {}
    title, once = d.get("title", ""), bool(d.get("once"))
    _ensure_no_submenu()
    match = next((e for e in _grub_entries() if e["title"] == title), None)
    if not match:
        return jsonify({"error": _("no GRUB entry named %(title)s", title=repr(title))}), 404
    entry = match["entry_id"] or title
    if once:
        # grub-reboot needs GRUB_DEFAULT=saved too
        if _set_grub_default("saved"):
            _run("update-grub", timeout=300)
        rc, out, err = _run("grub-reboot", entry)
    else:
        # A pin replaces any kernel family
        changed = _set_grub_default("saved")
        changed = _unset_family() or changed
        if changed:
            _run("update-grub", timeout=300)
        rc, out, err = _run("grub-set-default", entry)
    if rc != 0:
        return jsonify({"error": (err or out).strip()}), 500
    return jsonify({"ok": True})


@kernel_bp.route("/api/unset", methods=["POST"])
@login_required
def unset_boot():
    _unset_default()
    return jsonify({"ok": True})


@kernel_bp.route("/api/family", methods=["POST"])
@login_required
def set_family():
    family = (request.get_json(silent=True) or {}).get("family", "")
    if not FAMILY_RE.match(family):
        return jsonify({"error": _("invalid family")}), 400

    def job(task):
        rc = _ensure_no_submenu(task) or run_command(task, [FAMILY_TOOL, "set", family])
        return rc or _update_grub(task)
    return task_response(start_task(f"Boot family {_family_label(family, english=True)}", job))


@kernel_bp.route("/api/update-grub", methods=["POST"])
@login_required
def update_grub():
    return task_response(start_task("Update GRUB", _update_grub))


@kernel_bp.route("/api/kernels/<kver>/removal-plan")
@login_required
def kernel_removal_plan(kver):
    pkgs = _kernel_packages(kver)
    if kver == os.uname().release:
        return jsonify({"error": _("that is the running kernel")}), 409
    if not pkgs:
        return jsonify({"error": _("no installed packages for kernel %(kernel)s", kernel=kver)}), 404
    try:
        plan = _purge_plan(pkgs)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500
    return jsonify(_plan_json(plan))


@kernel_bp.route("/api/kernels/<kver>/delete", methods=["POST"])
@login_required
def delete_kernel(kver):
    if kver == os.uname().release:
        return jsonify({"error": _("that is the running kernel")}), 409
    pkgs = _kernel_packages(kver)
    if not pkgs:
        return jsonify({"error": _("no installed packages for kernel %(kernel)s", kernel=kver)}), 404
    return _purge_job(f"Delete kernel {kver}", pkgs)


# --- Proxmox ---

@kernel_bp.route("/api/proxmox/series")
@login_required
def proxmox_series():
    rc, out, _x = _run("apt-cache", "search", "--names-only", r"^proxmox-kernel-[0-9]+\.[0-9]+$")
    series = sorted({l.split()[0].removeprefix("proxmox-kernel-") for l in out.splitlines()},
                    key=lambda v: [int(x) for x in v.split(".")])
    rc, out, _x = _run("dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\n", "proxmox-kernel-*")
    installed = sorted({l.split("\t")[0].removeprefix("proxmox-kernel-") for l in out.splitlines()
                        if l.endswith("ii ") and SERIES_RE.match(l.split("\t")[0].removeprefix("proxmox-kernel-"))})
    return jsonify({"series": series or DEFAULT_SERIES, "from_repo": bool(series),
                    "installed": installed, "running_proxmox": os.uname().release.endswith("-pve")})


@kernel_bp.route("/api/proxmox/install", methods=["POST"])
@login_required
def install_proxmox():
    series = (request.get_json(silent=True) or {}).get("series", "")
    if not SERIES_RE.match(series):
        return jsonify({"error": _("invalid kernel series")}), 400

    def job(task):
        # The playbook selects the series as the boot family
        _unset_default(task)
        res = run_playbook("kernel/install_proxmox.yml", on_output=task.write, timeout=3600,
                           extra_vars={"kernel_series": series, "thothnas_bin": BIN_DIR})
        if res["stderr"].strip():
            task.write(res["stderr"])
        return res["rc"]
    return task_response(start_task(f"Install Proxmox kernel {series}", job))


def _remove_others_error():
    if not os.uname().release.endswith("-pve"):
        return _("boot into a Proxmox kernel first")
    if not _non_proxmox_packages():
        return _("there are no non-Proxmox kernels installed")
    return None


@kernel_bp.route("/api/proxmox/remove-others/plan")
@login_required
def remove_others_plan():
    err = _remove_others_error()
    if err:
        return jsonify({"error": err}), 409
    try:
        plan = _purge_plan(_non_proxmox_packages())
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500
    return jsonify(_plan_json(plan))


@kernel_bp.route("/api/proxmox/remove-others", methods=["POST"])
@login_required
def remove_others():
    err = _remove_others_error()
    if err:
        return jsonify({"error": err}), 409

    def after(task):
        # A Debian family or pinned entry would now point at a removed
        # kernel; a Proxmox family stays
        family = _family() or ""
        return 0 if family.startswith("pve") else _unset_default(task)
    return _purge_job("Remove non-Proxmox kernels", _non_proxmox_packages(), after)


# --- Debian ---

@kernel_bp.route("/api/debian/install", methods=["POST"])
@login_required
def install_debian():
    package = (request.get_json(silent=True) or {}).get("package", "")
    if package not in ("linux-image-amd64", "linux-headers-amd64"):
        return jsonify({"error": _("invalid package")}), 400

    def job(task):
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        rc = run_command(task, [*APT_GET, "--yes", "install", "--reinstall", package], env=env)
        if rc == 0 and package == "linux-image-amd64":
            # Boot the newest kernel again rather than a pinned Proxmox one
            rc = _unset_default(task) or _update_grub(task)
        return rc
    return task_response(start_task(f"Install {package}", job))


# --- Boot tools ---

def _tools() -> list:
    tools = []
    rc, out, _x = _run(ISO_TOOL, "status")
    for line in out.splitlines():
        parts = line.strip().split("\t")
        if len(parts) == 4:
            tools.append({"id": parts[0], "name": parts[1], "installed": parts[2] == "1",
                          "current": parts[3] == "1", "kind": "iso"})
    rc, out, _x = _run("dpkg-query", "-W", "-f=${db:Status-Status}\t${Version}", "memtest86+")
    parts = out.split("\t")
    installed = parts[0] == "installed"
    tools.append({"id": "memtest", "name": f"memtest86+ {parts[1]}" if installed else "memtest86+",
                  "installed": installed, "current": installed, "kind": "package"})
    return tools


@kernel_bp.route("/api/tools")
@login_required
def list_tools():
    return jsonify(_tools())


@kernel_bp.route("/api/tools/<tool>/<action>", methods=["POST"])
@login_required
def tool_action(tool, action):
    if tool not in ISO_TOOLS + ("memtest",) or action not in ("install", "remove"):
        return jsonify({"error": _("invalid tool or action")}), 400
    if tool == "memtest":
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        cmd = [*APT_GET, "--yes", "install" if action == "install" else "purge", "memtest86+"]
        job = lambda task: run_command(task, cmd, env=env)
    else:
        job = lambda task: (_ensure_no_submenu(task) if action == "install" else 0) \
            or run_command(task, [ISO_TOOL, action, tool])
    return task_response(start_task(f"{action.capitalize()} {tool}", job))


# --- Write ISO ---

def _isos() -> list:
    rc, out, _x = _run("find", "/boot", "-maxdepth", "3", "-type", "f", "-iname", "*.iso")
    return sorted(({"path": p, "name": os.path.basename(p)} for p in out.split("\n") if p.strip()),
                  key=lambda i: i["name"])


def _write_targets() -> list:
    """Whole disks safe to overwrite: nothing mounted (except removable media
    mounts) and no pool, array, volume or encrypted members."""
    rc, out, _x = _run("lsblk", "-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,MODEL,TRAN,RM,HOTPLUG,FSTYPE,MOUNTPOINT")
    try:
        disks = json.loads(out).get("blockdevices", [])
    except ValueError:
        return []

    def walk(dev):
        yield dev
        for child in dev.get("children") or []:
            yield from walk(child)

    targets = []
    for disk in disks:
        # zvols are VM disks and the like; the rest are virtual devices
        if disk.get("type") != "disk" or disk["name"].startswith(("zram", "loop", "zd", "nbd", "rbd", "drbd")):
            continue
        devs = list(walk(disk))
        if any(d.get("fstype") in IN_USE_FSTYPES for d in devs):
            continue
        if any(d.get("mountpoint") and not d["mountpoint"].startswith(("/media/", "/run/media/")) for d in devs):
            continue
        removable = str(disk.get("rm")) in ("1", "True", "true") or str(disk.get("hotplug")) in ("1", "True", "true") \
            or disk.get("tran") == "usb"
        size = int(disk.get("size") or 0)
        desc = f"{disk['path']} · {size / 1e9:.1f} GB"
        if disk.get("model"):
            desc += f" · {disk['model'].strip()}"
        if disk.get("tran"):
            desc += f" ({disk['tran']})"
        targets.append({"device": disk["path"], "description": desc, "removable": removable})
    return sorted(targets, key=lambda t: (not t["removable"], t["device"]))


@kernel_bp.route("/api/isos")
@login_required
def list_isos():
    return jsonify(_isos())


@kernel_bp.route("/api/write-targets")
@login_required
def list_write_targets():
    return jsonify(_write_targets())


@kernel_bp.route("/api/write-iso", methods=["POST"])
@login_required
def write_iso():
    d = request.get_json(silent=True) or {}
    iso, device = d.get("iso", ""), d.get("device", "")
    if iso not in {i["path"] for i in _isos()}:
        return jsonify({"error": _("unknown ISO")}), 400
    if device not in {t["device"] for t in _write_targets()}:
        return jsonify({"error": _("that drive is in use or not a whole disk")}), 400
    return task_response(start_task(f"Write {os.path.basename(iso)} to {device}",
                                    lambda task: run_command(task, [WRITE_TOOL, iso, device])))
