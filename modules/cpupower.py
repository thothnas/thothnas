#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""CPU power: how fast the processor runs and how much power it saves, set
with cpupower. The settings are applied by a oneshot unit ThothNAS writes,
so they come back after every boot; the kernel itself forgets them.

The page reads the current state from sysfs rather than from cpupower, so
it still shows something when cpupower can't run (an Ubuntu kernel without
its matching linux-tools package, say)."""

import glob
import os
import re
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _, ngettext
from restore import register_apply
from modules import svc
from tasks import start_task, task_response

cpupower_bp = Blueprint("cpupower", __name__)

SERVICE = "thothnas-cpupower.service"
UNIT_FILE = f"/etc/systemd/system/{SERVICE}"
PREFIX = "cpupower_"
# "" leaves that setting as the kernel chose it
DEFAULTS = {"enabled": "0", "governor": "", "min_mhz": "", "max_mhz": "", "epp": "",
            "boost": "", "perf_bias": "", "amd_mode": ""}
CPU_DIR = "/sys/devices/system/cpu"
AMD_MODES = ("active", "guided", "passive")
WORD_RE = re.compile(r"^[a-z_]{1,32}$")


def _ubuntu() -> bool:
    try:
        with open("/etc/os-release") as f:
            return dict(l.rstrip("\n").split("=", 1) for l in f if "=" in l).get("ID", "").strip('"') == "ubuntu"
    except OSError:
        return False


def _in_use() -> str:
    return _("CPU power settings are applied at boot; turn them off first") if os.path.exists(UNIT_FILE) else ""


# Ubuntu has no linux-cpupower package of its own: cpupower is a wrapper in
# linux-tools-common that runs the copy built for the running kernel, which
# the pre-install tasks add
FEATURE = register(Feature(
    id="cpupower", name=N_("CPU power"), section=N_("System"), icon="fa fa-microchip",
    description=N_("Choose how fast the processor runs and how much power it saves, kept after a restart."),
    packages=["linux-tools-common"] if _ubuntu() else ["linux-cpupower"],
    install_recommends=False,
    pre_install="kernel/cpupower_pre.yml",
    in_use=_in_use,
    host_only=N_("the processor itself"),
))
guard_blueprint(cpupower_bp, "cpupower")


# --- Reading the state ---

def _read(path) -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _int(path):
    v = _read(path)
    return int(v) if v.lstrip("-").isdigit() else None


def _policies() -> list:
    """One entry per cpufreq policy (a group of CPUs that change speed together)."""
    out = []
    for d in sorted(glob.glob(f"{CPU_DIR}/cpufreq/policy*"), key=lambda p: int(re.sub(r"\D", "", p) or 0)):
        khz = lambda n: _int(f"{d}/{n}")
        out.append({"name": os.path.basename(d), "cpus": _read(f"{d}/related_cpus") or _read(f"{d}/affected_cpus"),
                    "governor": _read(f"{d}/scaling_governor"), "cur": khz("scaling_cur_freq"),
                    "min": khz("scaling_min_freq"), "max": khz("scaling_max_freq"),
                    "epp": _read(f"{d}/energy_performance_preference")})
    return out


def _boost():
    """True/False, or None when the processor has no boost to switch."""
    v = _read(f"{CPU_DIR}/cpufreq/boost")
    if v in ("0", "1"):
        return v == "1"
    v = _read(f"{CPU_DIR}/intel_pstate/no_turbo")
    return v == "0" if v in ("0", "1") else None


def hardware() -> dict:
    """What this processor lets us change, and what it's set to now."""
    p0 = f"{CPU_DIR}/cpufreq/policy0"
    bias = _read(f"{CPU_DIR}/cpu0/power/energy_perf_bias")
    amd = _read(f"{CPU_DIR}/amd_pstate/status")
    return {
        "driver": _read(f"{p0}/scaling_driver"),
        "governors": _read(f"{p0}/scaling_available_governors").split(),
        "hw_min": _int(f"{p0}/cpuinfo_min_freq"), "hw_max": _int(f"{p0}/cpuinfo_max_freq"),
        "epps": _read(f"{p0}/energy_performance_available_preferences").split(),
        "boost": _boost(),
        "perf_bias": int(bias) if bias.isdigit() else None,
        # Only offered while amd-pstate is loaded; "disable" means it isn't driving the CPUs
        "amd_mode": amd if amd in AMD_MODES else None,
        "policies": _policies(),
    }


# --- Applying ---

def _commands(s) -> list:
    """The cpupower commands for the saved settings, in the order they must
    run: changing the AMD mode swaps the driver, which resets the rest."""
    cmds = []
    if s["amd_mode"]:
        cmds.append(["set", "-m", s["amd_mode"]])
    freq = []
    if s["governor"]:
        freq += ["-g", s["governor"]]
    if s["min_mhz"]:
        freq += ["-d", f"{s['min_mhz']}MHz"]
    if s["max_mhz"]:
        freq += ["-u", f"{s['max_mhz']}MHz"]
    if freq:
        cmds.append(["frequency-set", *freq])
    if s["epp"]:
        cmds.append(["set", "-e", s["epp"]])
    if s["boost"]:
        cmds.append(["set", "-t", s["boost"]])
    if s["perf_bias"]:
        cmds.append(["set", "-b", s["perf_bias"]])
    return cmds


def _unit(cmds) -> str:
    lines = [
        "# Generated by ThothNAS (System › CPU power); changes here are overwritten",
        "[Unit]",
        "Description=ThothNAS CPU power settings",
        # The msr module is needed for the Intel performance bias
        "After=systemd-modules-load.service",
        "",
        "[Service]",
        "Type=oneshot",
        "RemainAfterExit=yes",
    ]
    lines += ["ExecStart=/usr/bin/cpupower " + " ".join(c) for c in cmds]
    return "\n".join(lines + ["", "[Install]", "WantedBy=multi-user.target", ""])


def apply(write) -> int:
    """Write the unit for the saved settings and run it now, or remove it
    when they're turned off (what's set stays until the next restart)."""
    s = svc.settings(PREFIX, DEFAULTS)
    cmds = _commands(s)
    if s["enabled"] != "1" or not cmds:
        if os.path.exists(UNIT_FILE):
            svc.apply(SERVICE, False, write)
            os.remove(UNIT_FILE)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        write("CPU power settings are no longer applied at boot. "
              "The current ones stay until the next restart.\n")
        return 0
    if s["perf_bias"]:
        subprocess.run(["modprobe", "msr"], capture_output=True)
    with open(UNIT_FILE, "w") as f:
        f.write(_unit(cmds))
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    for c in cmds:
        write(f"$ cpupower {' '.join(c)}\n")
    rc = svc.apply(SERVICE, True, write)
    if rc == 0:
        write("Applied, and applied again at every boot.\n")
    return rc


def _values(d, hw) -> dict:
    """Checked against what this processor offers, so the unit doesn't fail at boot."""
    pick = lambda k: str(d.get(k) or "").strip()
    v = {"enabled": svc.flag(d.get("enabled"))}
    for k in ("governor", "epp", "amd_mode"):
        v[k] = pick(k)
        if v[k] and not WORD_RE.match(v[k]):
            raise ValueError(_("unknown %(name)s", name=k))
    if v["governor"] and v["governor"] not in hw["governors"]:
        raise ValueError(_("this processor has no %(name)s profile", name=v['governor']))
    if v["epp"] and v["epp"] not in hw["epps"]:
        raise ValueError(_("this processor has no %(name)s energy preference", name=v['epp']))
    if v["amd_mode"] and (v["amd_mode"] not in AMD_MODES or hw["amd_mode"] is None):
        raise ValueError(_("the AMD P-State mode can only be set while the amd-pstate driver is in use"))
    lo_hw = (hw["hw_min"] or 0) // 1000
    hi_hw = (hw["hw_max"] or 0) // 1000
    for k in ("min_mhz", "max_mhz"):
        v[k] = pick(k)
        if not v[k]:
            continue
        if not v[k].isdigit() or not hi_hw or not lo_hw <= int(v[k]) <= hi_hw:
            raise ValueError(_("speeds must be between %(low)s and %(high)s MHz", low=lo_hw, high=hi_hw) if hi_hw
                             else _("this processor's speed can't be limited"))
    if v["min_mhz"] and v["max_mhz"] and int(v["min_mhz"]) > int(v["max_mhz"]):
        raise ValueError(_("the lowest speed is above the highest"))
    v["boost"] = pick("boost")
    if v["boost"] not in ("", "0", "1") or (v["boost"] and hw["boost"] is None):
        raise ValueError(_("this processor has no boost to switch"))
    v["perf_bias"] = pick("perf_bias")
    if v["perf_bias"] and (not v["perf_bias"].isdigit() or not 0 <= int(v["perf_bias"]) <= 15):
        raise ValueError(_("the performance bias is a number from 0 to 15"))
    return v


# --- Routes ---

@cpupower_bp.route("/")
@login_required
def index():
    return render_template("cpupower/index.html")


@cpupower_bp.route("/api/state")
@login_required
def state():
    r = subprocess.run(["cpupower", "frequency-info"], capture_output=True, text=True,
                       errors="replace", env={**os.environ, "LC_ALL": "C"})
    return jsonify({"settings": svc.settings(PREFIX, DEFAULTS), "hw": hardware(),
                    "at_boot": os.path.exists(UNIT_FILE), "active": svc.active(SERVICE),
                    "info": (r.stdout + r.stderr).strip(), "info_ok": r.returncode == 0})


@cpupower_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    try:
        v = _values(request.get_json(silent=True) or {}, hardware())
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    svc.save_settings(PREFIX, v)
    return task_response(start_task("CPU power", lambda task: apply(task.write)))


# --- Configuration restore (restore.py) ---

register_apply("cpupower", apply, "services", feature="cpupower")
