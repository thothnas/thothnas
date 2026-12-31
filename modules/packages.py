#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Updates › Clean up: free space the system's packages take. Empty the
download cache, remove packages nothing needs any more, purge the settings
removed packages left behind, trim the system journal (and cap its size),
and review the packages installed by hand that nothing else needs, with a
suggestion for the ones a NAS usually does without.

Removals are planned with a dry run, the same way the Kernel page does it,
and refused when they would take something the system needs to boot or be
reached. A package the removal would only take because nothing needs it
any more (network-manager after a desktop, say) is marked as installed by
hand first, so it stays.
"""

import os
import re

from flask import Blueprint, jsonify, request

from auth import login_required
from features import FEATURES, _autoremove_set, _installed_packages, feature_status
from i18n import gettext as _
from modules import svc
from modules.kernel import _plan_error, _purge_plan, _sim_set
from restore import WriteTask, register_apply
from tasks import run_command, start_task, task_response

packages_bp = Blueprint("packages", __name__)

PREFIX = "packages_"
DEFAULTS = {"journal_max": ""}
ENV = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive",
       "PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin"}
APT_GET = ["apt-get", "-o", "Dpkg::Use-Pty=0"]
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}(:[a-z0-9-]+)?$")
JOURNAL_DIRS = ("/var/log/journal", "/run/log/journal")
JOURNAL_CONF = "/etc/systemd/journald.conf.d/thothnas.conf"
JOURNAL_SIZES = ("", "100M", "250M", "500M", "1G", "2G", "4G")
JOURNAL_TRIM = {"100M": "--vacuum-size=100M", "500M": "--vacuum-size=500M", "1G": "--vacuum-size=1G",
                "2weeks": "--vacuum-time=2weeks", "1month": "--vacuum-time=1month"}
# What the system needs to start, be reached over the network and mount its
# disks, and ThothNAS itself. Never removed from here, and kept (marked as
# installed by hand) when a removal would otherwise take them along, like
# the packages of the features in use (feature_packages). Kernels
# are removed on the Kernel page, which also updates the boot menu.
KEEP_RE = re.compile(
    r"^(thothnas.*|linux-(image|headers|modules|firmware|base).*|proxmox-(kernel|headers).*|pve-firmware|"
    r"grub.*|shim.*|efibootmgr|systemd.*|udev|"
    r"initramfs-tools.*|dracut.*|.*-microcode|firmware-.*|"
    r"openssh-server|openssh-client|ssh|sudo|login|passwd|libpam.*|"
    r"ifupdown.*|isc-dhcp-client|dhcpcd.*|network-manager|netplan\.io|wpasupplicant|iproute2|iputils-ping|"
    r"mdadm|lvm2|cryptsetup.*|zfs.*|btrfs-progs|xfsprogs|e2fsprogs|dosfstools|bcachefs-tools|"
    r"apt|apt-utils|dpkg|debconf|ca-certificates|python3|python3\.\d+|python3(\.\d+)?-minimal|ansible-core|cron|"
    r"locales|tzdata|console-setup|keyboard-configuration|"
    r"qemu-guest-agent|open-vm-tools|hyperv-daemons|virtualbox-guest-utils)$")
# Left by the Debian installer: needed while installing, rarely after
INSTALLER = {"installation-report", "laptop-detect", "discover", "os-prober", "tasksel", "tasksel-data",
             "task-laptop", "reportbug", "debian-faq", "doc-debian"}
DESKTOP_SECTIONS = {"x11", "gnome", "kde", "xfce", "games"}
DEVEL_SECTIONS = {"devel", "libdevel"}


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def _run(*cmd, timeout=60):
    return svc.capture(cmd, timeout=timeout, env=ENV)


def _tree_size(*dirs, match=lambda name: True) -> int:
    total = 0
    for top in dirs:
        for d, _dirs, files in os.walk(top):
            for name in files:
                if match(name):
                    try:
                        total += os.lstat(os.path.join(d, name)).st_blocks * 512
                    except OSError:
                        pass
    return total


# --- What is installed ---

def _names(field) -> set:
    """Package names a Depends-style field mentions, every alternative of an a | b."""
    out = set()
    for part in field.split(","):
        for alt in part.split("|"):
            name = alt.strip().split(" ", 1)[0].split("(", 1)[0].split(":", 1)[0]
            if name:
                out.add(name)
    return out


def installed() -> dict:
    """{name: info} for every package dpkg knows, installed or with settings left."""
    fmt = "\t".join(["${Package}", "${db:Status-Abbrev}", "${Installed-Size}", "${Section}", "${Priority}",
                     "${Essential}", "${Depends}", "${Pre-Depends}", "${Recommends}", "${Provides}",
                     "${binary:Summary}"]) + "\n"
    rc, out, err = _run("dpkg-query", "-W", "-f", fmt)
    if rc != 0:
        raise RuntimeError(err.strip() or "dpkg-query failed")
    pkgs = {}
    for line in out.splitlines():
        f = line.split("\t")
        if len(f) < 11:
            continue
        name, status, size, section, priority, essential, dep, predep, rec, prov, summary = f[:11]
        pkgs[name] = {"name": name, "state": status[:2], "size": int(size) * 1024 if size.isdigit() else 0,
                      "section": section.rsplit("/", 1)[-1], "priority": priority, "essential": essential == "yes",
                      "needs": _names(dep) | _names(predep) | _names(rec), "provides": _names(prov),
                      "summary": summary}
    return pkgs


def _protected(p) -> bool:
    return p["essential"] or p["priority"] in ("required", "important") or bool(KEEP_RE.match(p["name"]))


def feature_packages() -> dict:
    """{package: feature name} for every feature a section uses, also one
    found installed outside ThothNAS: then no metapackage depends on its
    packages, and they would look unneeded."""
    out = {}
    for f in FEATURES.values():
        if feature_status(f)["state"] != "missing":
            for name in (f.metapackage, *f.packages):
                out.setdefault(name, f.name)
    return out


def _suggestion(p, local) -> str:
    """Why a NAS probably doesn't need this package, or ""."""
    name, section = p["name"], p["section"]
    if name in INSTALLER:
        return (_("Left from installing the system; only needed if another operating system is on this machine")
                if name == "os-prober" else _("Left from installing the system"))
    if section in DESKTOP_SECTIONS or re.match(r"^(task-.*-desktop|task-desktop|xserver-xorg.*)$", name):
        return _("Desktop software; a NAS without a screen doesn't use it")
    if section == "doc" or name.endswith("-doc"):
        return _("Documentation")
    if section in DEVEL_SECTIONS or name.endswith("-dev") or name == "build-essential":
        return _("Tools for building software")
    if name in local:
        return _("No package source offers it any more (left from an older release, or installed from a file)")
    return ""


def _local() -> set:
    """Installed packages no configured package source offers."""
    rc, out, _ = _run("apt", "list", "--installed")
    return {line.split("/", 1)[0] for line in out.splitlines() if "local]" in line} if rc == 0 else set()


def leaves(pkgs=None) -> list:
    """Packages installed by hand that no other installed package needs
    (depends on or recommends), the ones that can go without taking others."""
    pkgs = pkgs or installed()
    on = {n: p for n, p in pkgs.items() if p["state"] == "ii"}
    needed = set()
    for p in on.values():
        needed |= p["needs"] - {p["name"]}
    rc, out, _ = _run("apt-mark", "showmanual")
    manual = set(out.split()) if rc == 0 else set()
    local, features = _local(), feature_packages()
    rows = []
    for name in sorted(manual & set(on)):
        p = on[name]
        if name in needed or p["provides"] & needed or _protected(p) or name in features:
            continue
        rows.append({"name": name, "size": p["size"], "section": p["section"], "summary": p["summary"],
                     "reason": _suggestion(p, local)})
    return rows


# --- Caches, leftovers, journal ---

def cache_size() -> int:
    """The downloaded packages. Not apt's *.bin index files: apt-get clean
    deletes them too, but any apt command makes them again straight away."""
    return _tree_size("/var/cache/apt/archives", match=lambda n: n.endswith(".deb"))


def autoremove_info(pkgs=None) -> dict:
    names = sorted(_autoremove_set())
    pkgs = pkgs or installed()
    rows = [{"name": n, "size": pkgs.get(n, {}).get("size", 0), "summary": pkgs.get(n, {}).get("summary", "")}
            for n in names]
    return {"packages": rows, "size": sum(r["size"] for r in rows)}


def journal_size() -> int:
    return _tree_size(*JOURNAL_DIRS)


def clean_cache(task) -> int:
    return run_command(task, ["apt-get", "clean"], env=ENV)


def autoremove(task) -> int:
    rc = run_command(task, [*APT_GET, "-y", "autoremove"], env=ENV)
    _installed_packages(refresh=True)
    return rc


def trim_journal(task, keep) -> int:
    run_command(task, ["journalctl", "--rotate"], env=ENV)
    return run_command(task, ["journalctl", JOURNAL_TRIM[keep]], env=ENV)


def _apply_journal(task) -> int:
    """Write (or drop) the journal size cap and let journald pick it up."""
    limit = _settings()["journal_max"]
    if limit:
        os.makedirs(os.path.dirname(JOURNAL_CONF), exist_ok=True)
        with open(JOURNAL_CONF, "w") as f:
            f.write(f"# Written by ThothNAS (Updates › Clean up)\n[Journal]\nSystemMaxUse={limit}\n")
    elif os.path.exists(JOURNAL_CONF):
        os.unlink(JOURNAL_CONF)
    return run_command(task, ["systemctl", "restart", "systemd-journald"], env=ENV)


# --- Removing packages ---

def plan(names) -> dict:
    """What purging names takes, what stays because the system needs it, and
    an error when a needed package would go as a direct consequence."""
    pkgs, features = installed(), feature_packages()

    def kept(n):
        return n in features or (n in pkgs and _protected(pkgs[n]))

    direct = _sim_set("purge", *names)
    p = _purge_plan(names)
    need = [n for n in sorted(direct) if kept(n)]
    keep = [n for n in p["packages"] if n not in direct and kept(n)]
    removed = [n for n in p["packages"] if n not in keep]
    error = _plan_error(p)
    if not error and p["update_first"]:
        error = f"update the {', '.join(p['update_first'])} feature on the Features page first"
    used = sorted({features[n] for n in need if n in features})
    if not error and used:
        error = (f"this would remove packages the {', '.join(used)} feature uses; "
                 f"uninstall the feature on the Features page instead")
    if not error and need:
        error = f"this would remove {', '.join(need)}, which the system needs to start or be reached"
    return {"packages": removed, "keep": keep, "size": sum(pkgs[n]["size"] for n in removed if n in pkgs),
            "error": error}


def remove(names, task) -> int:
    """Plan again (never trust the page), keep what the system needs, purge."""
    p = plan(names)
    if p["error"]:
        task.write(f"Refusing: {p['error']}\n")
        return 1
    if p["keep"]:
        task.write(f"Keeping {', '.join(p['keep'])}: the system or a feature in use needs them\n")
        rc = run_command(task, ["apt-mark", "manual", *p["keep"]], env=ENV)
        if rc:
            return rc
        p = plan(names)
        if p["error"] or p["keep"]:
            task.write(f"Refusing: {p['error'] or 'the system still needs ' + ', '.join(p['keep'])}\n")
            return 1
    if not p["packages"]:
        task.write("Nothing to remove\n")
        return 0
    rc = run_command(task, [*APT_GET, "-y", "purge", *p["packages"]], env=ENV)
    _installed_packages(refresh=True)
    return rc


# --- Routes ---

def _pkg_list(d):
    names = d.get("packages")
    if not isinstance(names, list) or not names or not all(isinstance(n, str) and PKG_RE.match(n) for n in names):
        return None
    return sorted(set(names))


@packages_bp.route("/api/overview")
@login_required
def overview():
    try:
        pkgs = installed()
        auto = autoremove_info(pkgs)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500
    leftovers = [{"name": n, "summary": p["summary"]} for n, p in sorted(pkgs.items()) if p["state"] == "rc"]
    return jsonify({"cache": cache_size(), "autoremove": auto, "leftovers": leftovers,
                    "journal": {"size": journal_size(), "max": _settings()["journal_max"]}})


@packages_bp.route("/api/leaves")
@login_required
def list_leaves():
    try:
        return jsonify(leaves())
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500


@packages_bp.route("/api/clean-cache", methods=["POST"])
@login_required
def start_clean_cache():
    return task_response(start_task("Empty the package cache", clean_cache))


@packages_bp.route("/api/autoremove", methods=["POST"])
@login_required
def start_autoremove():
    return task_response(start_task("Remove packages nothing needs", autoremove))


@packages_bp.route("/api/leftovers", methods=["POST"])
@login_required
def purge_leftovers():
    names = _pkg_list(request.get_json(silent=True) or {})
    if not names:
        return jsonify({"error": _("choose the packages whose settings to delete")}), 400
    pkgs = installed()
    if any(pkgs.get(n, {}).get("state") != "rc" for n in names):
        return jsonify({"error": _("only removed packages' leftover settings can be deleted here")}), 400
    return task_response(start_task("Delete leftover package settings",
                                    lambda task: run_command(task, [*APT_GET, "-y", "purge", *names], env=ENV)))


@packages_bp.route("/api/journal/trim", methods=["POST"])
@login_required
def start_trim_journal():
    keep = (request.get_json(silent=True) or {}).get("keep")
    if keep not in JOURNAL_TRIM:
        return jsonify({"error": _("choose how much of the journal to keep")}), 400
    return task_response(start_task("Trim the system journal", lambda task: trim_journal(task, keep)))


@packages_bp.route("/api/journal/limit", methods=["PUT"])
@login_required
def put_journal_limit():
    limit = (request.get_json(silent=True) or {}).get("max", "")
    if limit not in JOURNAL_SIZES:
        return jsonify({"error": _("choose one of the sizes offered")}), 400
    svc.save_settings(PREFIX, {"journal_max": limit})
    return task_response(start_task("Set the journal's size limit", _apply_journal))


@packages_bp.route("/api/plan", methods=["POST"])
@login_required
def removal_plan():
    names = _pkg_list(request.get_json(silent=True) or {})
    if not names:
        return jsonify({"error": _("select at least one package")}), 400
    try:
        return jsonify(plan(names))
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500


@packages_bp.route("/api/remove", methods=["POST"])
@login_required
def start_remove():
    names = _pkg_list(request.get_json(silent=True) or {})
    if not names:
        return jsonify({"error": _("select at least one package")}), 400
    return task_response(start_task(f"Remove {', '.join(names) if len(names) <= 3 else f'{len(names)} packages'}",
                                    lambda task: remove(names, task)))


def restore_apply(write) -> int:
    return _apply_journal(WriteTask(write)) if _settings()["journal_max"] or os.path.exists(JOURNAL_CONF) else 0


register_apply("packages", restore_apply, "services")
