#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""System › NVIDIA: the NVIDIA driver for video encoding, CUDA and AI tools,
and the container toolkit so Docker can hand the card to containers.

The driver comes from NVIDIA's own Debian repository rather than Debian's
non-free one: Debian's lags far behind and doesn't build against backports
or Proxmox kernels. It is headless (nvidia-driver-cuda: CUDA, NVENC/NVDEC,
NVML, no X) with the open kernel modules, which need a Turing (GeForce 16,
RTX 20) or newer card, built by DKMS. The headers metapackage that follows
the kernel metapackage is part of the feature, so every kernel update brings
the headers DKMS builds against; a check here alerts when a kernel ends up
without the module anyway. An optional series (NVIDIA's pinning packages)
keeps updates on one driver branch.

On Ubuntu, Ubuntu's own signed driver is the way; the page works with it
too, since the section only needs nvidia-smi.
"""

import glob
import json
import os
import re
import shutil
import time

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from features import (FEATURES, Feature, feature_status, guard_blueprint, is_installed, register,
                      unavailable_reason, update_in_task)
from i18n import N_, gettext as _
from restore import register_apply
from tasks import run_command, start_task, task_response
from modules import notify, svc

nvidia_bp = Blueprint("nvidia", __name__)

PREFIX = "nvidia_"
DEFAULTS = {"branch": ""}
MODPROBE = "/etc/modprobe.d/thothnas-nvidia.conf"
MODPROBE_TEXT = ("# Written by ThothNAS (System > NVIDIA): the NVIDIA driver takes the card\n"
                 "blacklist nouveau\noptions nouveau modeset=0\n")
DAEMON_JSON = "/etc/docker/daemon.json"
BRANCH_RE = re.compile(r"^\d{3}$")
# What the open kernel modules support: Turing and newer. Turing's first
# device ids start at 0x1e00; everything below is Volta or older
MIN_DEVICE_ID = 0x1E00
TEST_IMAGE = "debian:stable-slim"
ENV = {**os.environ, "LC_ALL": "C"}
# Compose lines that give a service the card; NVENC/NVDEC need "video"
COMPOSE_SNIPPET = """    environment:
      - NVIDIA_DRIVER_CAPABILITIES=compute,video,utility
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]"""


def _run(*cmd, timeout=30):
    return svc.capture(cmd, timeout=timeout, env=ENV)


def _read(path, default="") -> str:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return default


def _natural(k):
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", k)]


# --- The cards ---

def cards() -> list:
    """NVIDIA graphics cards on the PCI bus with the driver bound to each,
    read from sysfs (no lspci needed)."""
    out = []
    for dev in sorted(glob.glob("/sys/bus/pci/devices/*")):
        if _read(f"{dev}/vendor").strip() != "0x10de":
            continue
        # 0x0300 VGA, 0x0302 3D controller (cards without outputs)
        if not _read(f"{dev}/class").strip().startswith(("0x0300", "0x0302")):
            continue
        try:
            device = int(_read(f"{dev}/device").strip(), 16)
        except ValueError:
            continue
        driver = os.path.basename(os.path.realpath(f"{dev}/driver")) if os.path.exists(f"{dev}/driver") else ""
        rc, name, _x = _run("lspci", "-mm", "-s", os.path.basename(dev), timeout=10)
        fields = re.findall(r'"([^"]*)"', name)
        out.append({"address": os.path.basename(dev), "device": f"{device:04x}",
                    "name": fields[2] if len(fields) > 2 else f"NVIDIA device {device:04x}",
                    "driver": driver, "supported": device >= MIN_DEVICE_ID})
    return out


def _unavailable() -> str:
    if os.uname().machine != "x86_64":
        return "NVIDIA's driver repository here is for 64-bit PCs (amd64) only"
    if re.search(r"^ID=\"?ubuntu\"?$", _read("/etc/os-release"), re.M):
        return ("on Ubuntu, use Ubuntu's own NVIDIA driver: run ubuntu-drivers install --gpgpu in the "
                "Terminal, then restart. This page then shows the card")
    found = cards()
    if not found:
        return "no NVIDIA graphics card was found"
    if not any(c["supported"] for c in found):
        return (f"the {found[0]['name']} is older than the GeForce 16 and RTX 20 series, and the "
                "current NVIDIA driver no longer supports it")
    return ""


def _gpu_processes() -> list:
    rc, out, _x = _run("nvidia-smi", "--query-compute-apps=pid,process_name,used_memory",
                      "--format=csv,noheader,nounits")
    procs = []
    for line in out.splitlines() if rc == 0 else []:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) == 3 and parts[0].isdigit():
            procs.append({"pid": int(parts[0]), "name": parts[1], "memory_mb": _num(parts[2])})
    return procs


def _driver_in_use() -> str:
    if feature_status(FEATURES["nvidia-container"])["state"] in ("installed", "outdated"):
        return "NVIDIA for containers is installed; uninstall it first"
    procs = _gpu_processes()
    if procs:
        names = sorted({os.path.basename(p["name"]) for p in procs})
        return f"programs are using the card ({', '.join(names)}); stop them first"
    return ""


def _hook_vars() -> dict:
    return {"nvidia_branch": svc.settings(PREFIX, DEFAULTS)["branch"], "nvidia_modprobe": MODPROBE}


FEATURE = register(Feature(
    id="nvidia", name=N_("NVIDIA driver"), section=N_("System"), icon="fa fa-display",
    description=N_("NVIDIA's driver for GeForce and RTX cards, for video encoding (NVENC), CUDA and AI tools such "
                   "as Ollama. Without a desktop."),
    # nvidia-driver-cuda is the driver without X: CUDA, NVENC/NVDEC, NVML, nvidia-persistenced, and
    # nvidia-smi (it replaces the separate nvidia-smi package, so that one can't be listed too)
    packages=["nvidia-kernel-open-dkms", "nvidia-driver-cuda", "libcuda1", "dkms"],
    # The DKMS package recommends the full (desktop) driver
    install_recommends=False,
    pre_install="nvidia/driver_prepare.yml",
    post_install="nvidia/driver_loaded.yml",
    post_uninstall="nvidia/driver_cleanup.yml",
    hook_vars=_hook_vars,
    needs_reboot=True,
    install_note=N_("Adds NVIDIA's apt repository (developer.download.nvidia.com) and builds the driver for your "
                    "kernel with DKMS, which takes a few minutes. It works with cards from the GeForce 16 and "
                    "RTX 20 series on. Restart afterwards to use it."),
    host_only=N_("the host's kernel and the graphics card itself"),
    unavailable=_unavailable,
    in_use=_driver_in_use,
    # Ubuntu's driver, or one installed by hand, works with the page too
    ready=lambda: shutil.which("nvidia-smi") is not None,
))
guard_blueprint(nvidia_bp, "nvidia")


def _docker_ready() -> bool:
    return "docker" in FEATURES and is_installed("docker")


def _toolkit_unavailable() -> str:
    if not _docker_ready():
        return "install Docker first"
    if not is_installed("nvidia"):
        return "install the NVIDIA driver first"
    return ""


FEATURE_CONTAINER = register(Feature(
    id="nvidia-container", name=N_("NVIDIA for containers"), section=N_("Containers"), icon="fa fa-display",
    description=N_("Lets Docker containers such as Jellyfin, Plex, Immich and Ollama use the NVIDIA card."),
    packages=["nvidia-container-toolkit"],
    pre_install="nvidia/toolkit_repo.yml",
    post_install="nvidia/toolkit_docker.yml",
    post_uninstall="nvidia/toolkit_cleanup.yml",
    hook_vars={"docker_daemon_json": DAEMON_JSON},
    lives_on=N_("System › NVIDIA"),
    install_note=N_("Adds NVIDIA's container toolkit repository (nvidia.github.io) and sets Docker up to give the "
                    "card to containers that ask for it. Docker restarts, and its containers with it."),
    host_only=N_("the host's kernel and the graphics card itself"),
    unavailable=_toolkit_unavailable,
))


# --- Reading the state ---

def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


GPU_FIELDS = ["index", "name", "uuid", "pci.bus_id", "driver_version", "pstate", "temperature.gpu",
              "fan.speed", "utilization.gpu", "utilization.memory", "utilization.encoder",
              "utilization.decoder", "memory.used", "memory.total", "power.draw", "power.limit",
              "encoder.stats.sessionCount"]
TEXT_FIELDS = {"index", "name", "uuid", "pci.bus_id", "driver_version", "pstate"}


def gpus():
    """(cards nvidia-smi reports, its error). Older drivers lack some fields,
    so it's asked again without the encoder ones before giving up."""
    err = ""
    for fields in (GPU_FIELDS, GPU_FIELDS[:10] + GPU_FIELDS[12:16]):
        rc, out, e = _run("nvidia-smi", f"--query-gpu={','.join(fields)}", "--format=csv,noheader,nounits",
                          timeout=20)
        if rc == 0:
            rows = []
            for line in out.splitlines():
                vals = [v.strip() for v in line.split(", ")]
                if len(vals) != len(fields):
                    continue
                rows.append({f.replace(".", "_"): (v if f in TEXT_FIELDS else _num(v)) for f, v in zip(fields, vals)})
            return rows, ""
        err = (out or e).strip()
    return [], err


def _loaded_version() -> str:
    m = re.search(r"Kernel Module\s.*?\s(\d+\.\d+(?:\.\d+)?)\s", _read("/proc/driver/nvidia/version"))
    return m.group(1) if m else ""


def _installed_version() -> str:
    for pkg in ("nvidia-kernel-open-dkms", "libcuda1", "nvidia-smi"):
        rc, out, _x = _run("dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", pkg)
        if rc == 0 and out.startswith("ii"):
            return out.split("\t", 1)[1].split("-")[0]
    return ""


def kernels() -> list:
    """Installed kernels: whether each has headers (DKMS can build for it)
    and the nvidia module."""
    running = os.uname().release
    names = {os.path.basename(p)[len("vmlinuz-"):] for p in glob.glob("/boot/vmlinuz-*")}
    names.add(running)
    out = []
    for k in sorted(names, key=_natural):
        mods = glob.glob(f"/lib/modules/{k}/**/nvidia.ko*", recursive=True)
        out.append({"kernel": k, "running": k == running, "headers": os.path.exists(f"/lib/modules/{k}/build"),
                    "module": bool(mods), "dkms": any("/updates/" in m for m in mods)})
    return out


def next_kernel(ks) -> dict:
    """The kernel GRUB starts next (as the Kernel page works it out), or
    the newest one when that can't be told."""
    try:
        from modules import kernel as kmod
        default = next((e["kernel"] for e in kmod._kernel_list()["kernels"] if e["default"] and e["kernel"]), "")
    except Exception:
        default = ""
    return next((k for k in ks if k["kernel"] == default), ks[-1])


def _secure_boot() -> str:
    """"on", "off", or "" when it can't be told (no mokutil, BIOS boot)."""
    rc, out, err = _run("mokutil", "--sb-state", timeout=10)
    text = (out + err).lower()
    if "enabled" in text:
        return "on"
    if "disabled" in text or "not supported" in text:
        return "off"
    return ""


def _mok_enrolled():
    """Whether DKMS's signing key is enrolled for Secure Boot, or None when there's no key."""
    for key in ("/var/lib/dkms/mok.pub", "/var/lib/shim-signed/mok/MOK.der"):
        if os.path.exists(key):
            rc, out, err = _run("mokutil", "--test-key", key, timeout=10)
            return "already enrolled" in (out + err)
    return None


def _module_loaded() -> bool:
    return os.path.isdir("/sys/module/nvidia")


def _docker_runtime() -> bool:
    try:
        with open(DAEMON_JSON) as f:
            return "nvidia" in (json.load(f).get("runtimes") or {})
    except (OSError, ValueError, AttributeError):
        return False


def _branches() -> list:
    """Driver series NVIDIA's repository offers, newest first."""
    rc, out, _x = _run("apt-cache", "pkgnames", "nvidia-driver-pinning-", timeout=30)
    found = {p.rsplit("-", 1)[1] for p in out.split() if BRANCH_RE.match(p.rsplit("-", 1)[1])}
    return sorted(found, reverse=True)


def _candidate() -> str:
    rc, out, _x = _run("apt-cache", "policy", "nvidia-kernel-open-dkms", timeout=30)
    m = re.search(r"^\s*Candidate:\s*(\S+)", out, re.M)
    return m.group(1).split("-")[0] if m and m.group(1) != "(none)" else ""


def status() -> dict:
    """What's wrong, as problems [{level, text}], plus what the page shows."""
    loaded, installed = _loaded_version(), _installed_version()
    ks = kernels()
    running = next(k for k in ks if k["running"])
    upcoming = next_kernel(ks)
    problems = []
    if not _module_loaded():
        if os.path.isdir("/sys/module/nouveau"):
            problems.append({"level": "warning", "text": _("The card is still run by the open-source nouveau "
                                                           "driver. Restart to switch to the NVIDIA driver.")})
        elif not running["module"]:
            problems.append({"level": "error", "text": (
                _("The driver isn't built for the running kernel (%(kernel)s).", kernel=running["kernel"])
                if running["headers"] else
                _("The driver isn't built for the running kernel (%(kernel)s), which has no headers to build it "
                  "with.", kernel=running["kernel"]))})
        else:
            problems.append({"level": "error", "text": _("The driver didn't load. The kernel log below says why.")})
    elif installed and loaded and loaded != installed:
        problems.append({"level": "warning", "text": _("The driver was updated to %(installed)s, but %(loaded)s is "
                                                       "still running. Restart to finish the update.",
                                                       installed=installed, loaded=loaded)})
    if not upcoming["module"] and not upcoming["running"]:
        problems.append({"level": "error", "text": (
            _("Kernel %(kernel)s starts next but has no NVIDIA driver: its build failed. Try Rebuild, or start the "
              "current kernel on the Kernel page.", kernel=upcoming["kernel"]) if upcoming["headers"] else
            _("Kernel %(kernel)s starts next but has no NVIDIA driver: it has no headers to build with.",
              kernel=upcoming["kernel"]))})
    sb = _secure_boot()
    if sb == "on" and _mok_enrolled() is False:
        problems.append({"level": "error", "text": _("Secure Boot is on and the driver's signing key isn't "
                                                     "enrolled, so the firmware refuses the driver. See Secure Boot "
                                                     "below.")})
    return {"loaded": loaded, "installed": installed, "kernels": ks, "secure_boot": sb, "problems": problems}


def _kernel_log() -> str:
    rc, out, _x = _run("journalctl", "-k", "-b", "--no-pager", "-o", "short", "--grep", "nvidia|nouveau|NVRM",
                      timeout=20)
    return "\n".join(out.splitlines()[-40:]) if rc == 0 else ""


def _feature_info(f) -> dict:
    st = feature_status(f)
    return {"id": f.id, "name": f.name, "state": st["state"], "reason": st["reason"], "usable": is_installed(f.id),
            "unavailable": unavailable_reason(f)}


# --- Routes ---

@nvidia_bp.route("/")
@login_required
def index():
    return render_template("nvidia/index.html", snippet=COMPOSE_SNIPPET)


@nvidia_bp.route("/api/state")
@login_required
def state():
    rows, err = gpus()
    return jsonify({
        "gpus": rows, "error": err, "processes": _gpu_processes(), "cards": cards(), **status(),
        "settings": svc.settings(PREFIX, DEFAULTS), "driver": _feature_info(FEATURE),
        "container": {**_feature_info(FEATURE_CONTAINER), "runtime": _docker_runtime()},
        "log": _kernel_log(),
    })


@nvidia_bp.route("/api/versions")
@login_required
def versions():
    """Slower (apt): the series on offer and the newest driver."""
    return jsonify({"branches": _branches(), "candidate": _candidate(), "managed": feature_status(FEATURE)["state"]
                    in ("installed", "outdated")})


@nvidia_bp.route("/api/series", methods=["POST"])
@login_required
def put_settings():
    branch = str((request.get_json(silent=True) or {}).get("branch", "")).strip()
    if branch and (not BRANCH_RE.match(branch) or branch not in _branches()):
        return jsonify({"error": _("pick a driver series from the list")}), 400
    if feature_status(FEATURE, refresh=True)["state"] not in ("installed", "outdated"):
        return jsonify({"error": _("the driver wasn't installed by ThothNAS, so its series can't be set here")}), 409
    svc.save_settings(PREFIX, {"branch": branch})
    note = (f"Keeping the driver on the {branch} series" if branch else "Following the newest driver series")
    return task_response(start_task("NVIDIA driver series", lambda task: update_in_task(FEATURE, task, note)))


def _rebuild(task) -> int:
    """Build the module for every kernel that has headers but not the module."""
    todo = [k["kernel"] for k in kernels() if k["headers"] and not k["module"]]
    if not todo:
        task.write("Every kernel with headers already has the driver.\n")
        return 0
    rc = 0
    for k in todo:
        task.write(f"\nBuilding the driver for {k}\n")
        rc = run_command(task, ["dkms", "autoinstall", "-k", k]) or rc
    return rc


@nvidia_bp.route("/api/rebuild", methods=["POST"])
@login_required
def rebuild():
    if not shutil.which("dkms"):
        return jsonify({"error": _("this driver isn't built with DKMS")}), 409
    return task_response(start_task("Build the NVIDIA driver", _rebuild))


def _test_container(task) -> int:
    task.write(f"Starting a {TEST_IMAGE} container with the card; the toolkit adds nvidia-smi to it\n")
    return run_command(task, ["docker", "run", "--rm", "--gpus", "all", TEST_IMAGE, "nvidia-smi"])


@nvidia_bp.route("/api/test-container", methods=["POST"])
@login_required
def test_container():
    if not is_installed("nvidia-container"):
        return jsonify({"error": _("install NVIDIA for containers first")}), 409
    return task_response(start_task("Test the card in a container", _test_container))


# --- Notifications check ---

def check():
    """Alert when the driver is missing for the kernel that starts next (a
    kernel update whose build failed) or didn't load after a start."""
    if not is_installed("nvidia"):
        notify.alert("gpu:kernel", "gpu", None)
        notify.alert("gpu:loaded", "gpu", None)
        return
    k = next_kernel(kernels())
    if k["module"]:
        notify.alert("gpu:kernel", "gpu", None, f"The NVIDIA driver is built for kernel {k['kernel']} again")
    else:
        why = "its build failed" if k["headers"] else "it has no headers to build the driver with"
        notify.alert("gpu:kernel", "gpu", ("error", f"Kernel {k['kernel']} has no NVIDIA driver",
                                           f"Kernel {k['kernel']} starts next, but {why}. Started with it, the "
                                           "card won't work. Open System › NVIDIA to rebuild it, or pick the "
                                           "kernel you have now on the Kernel page."))
    # Give a start a few minutes before calling a missing module a failure
    try:
        uptime = float(_read("/proc/uptime", "0").split()[0])
    except (ValueError, IndexError):
        uptime = 0
    if uptime < 600:
        return
    # nouveau still loaded is an install waiting for its restart, not a failure
    if _module_loaded():
        notify.alert("gpu:loaded", "gpu", None, "The NVIDIA driver is loaded again")
    elif not os.path.isdir("/sys/module/nouveau"):
        notify.alert("gpu:loaded", "gpu", ("error", "The NVIDIA driver didn't load",
                                           _kernel_log() or "The kernel log says nothing about it."))


notify.register_check("nvidia", check, 600)


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    """The nouveau blacklist; the series is applied when the feature is installed."""
    if feature_status(FEATURE, refresh=True)["state"] not in ("installed", "outdated"):
        return 0
    if _read(MODPROBE) != MODPROBE_TEXT:
        with open(MODPROBE, "w") as f:
            f.write(MODPROBE_TEXT)
        write(f"Wrote {MODPROBE}; restart to use the NVIDIA driver\n")
    return 0


register_apply("nvidia", restore_apply, "services", feature="nvidia")
