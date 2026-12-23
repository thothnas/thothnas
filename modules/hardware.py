#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Hardware: what's in the box, read on request and never changed. Mostly from
/sys and /proc so it works without extra packages; the PCI, USB, memory slot and
NIC link mode details appear only when lspci, lsusb, dmidecode or ethtool are
installed. ARM boards have no DMI and VMs report odd values, so every source
is optional."""

import glob
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import time

import psutil
from flask import Blueprint, jsonify, render_template

from auth import login_required
from modules import disktemp
from i18n import N_, gettext as _, ngettext

hardware_bp = Blueprint("hardware", __name__)

PCI_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
# SMBIOS chassis types worth naming; the rest show as their number
CHASSIS = {3: "Desktop", 4: "Low-profile desktop", 6: "Mini tower", 7: "Tower", 9: "Laptop", 10: "Notebook",
           13: "All-in-one", 17: "Main server chassis", 23: "Rack mount", 24: "Sealed-case PC", 35: "Mini PC"}


def _read(path) -> str:
    try:
        with open(path, errors="replace") as f:
            return f.read().strip("\x00\n ")
    except OSError:
        return ""


def _run(cmd, timeout=15) -> str:
    """stdout of a command, or "" when it's missing or fails."""
    if not shutil.which(cmd[0]):
        return ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return ""
    return r.stdout


def _dmi(key) -> str:
    v = _read(f"/sys/class/dmi/id/{key}")
    # Placeholders boards ship with instead of real values
    return "" if v.lower() in ("", "default string", "to be filled by o.e.m.", "system product name",
                               "system manufacturer", "not specified", "none") else v


def _os_name() -> str:
    for line in _read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip('"')
    return ""


def _system():
    chassis = _read("/sys/class/dmi/id/chassis_type")
    virt = _run(["systemd-detect-virt"]).strip()
    return {
        "vendor": _dmi("sys_vendor"),
        "model": _dmi("product_name") or _read("/proc/device-tree/model"),
        "version": _dmi("product_version"),
        "board": " ".join(filter(None, (_dmi("board_vendor"), _dmi("board_name"), _dmi("board_version")))),
        "firmware": " ".join(filter(None, (_dmi("bios_vendor"), _dmi("bios_version"),
                                            f"({_dmi('bios_date')})" if _dmi("bios_date") else ""))),
        "chassis": CHASSIS.get(int(chassis), "") if chassis.isdigit() else "",
        "virtual": "" if virt in ("", "none") else virt,
        "hostname": socket.gethostname(),
        "os": _os_name(),
        "kernel": os.uname().release,
        "arch": os.uname().machine,
        "uptime": int(time.time() - psutil.boot_time()),
    }


def _lscpu():
    """lscpu's fields, flattened; a field seen more than once (big.LITTLE ARM
    chips list each core type) keeps every value."""
    try:
        rows = json.loads(_run(["lscpu", "-J"]) or "{}").get("lscpu", [])
    except ValueError:
        return {}
    out = {}

    def walk(items):
        for it in items:
            out.setdefault(it.get("field", "").rstrip(":"), []).append(it.get("data") or "")
            walk(it.get("children", []))
    walk(rows)
    return out


def _riscv_h() -> bool:
    """Whether the RISC-V harts have the H (hypervisor) extension, which KVM
    needs: an h among the single letters of the isa line (rv64imafdch_...) or
    an _h of its own."""
    for line in _read("/proc/cpuinfo").splitlines():
        if line.split(":", 1)[0].strip() == "isa":
            parts = line.split(":", 1)[1].strip().lower().split("_")
            return "h" in parts[0][4:] or "h" in parts[1:]
    return False


def _virt(arch, lscpu_virt, flags, kvm):
    """What the processor offers for VMs and, when /dev/kvm is missing, why.
    Only x86 names it in lscpu; ARM has no flag for it and RISC-V lists the H
    extension in /proc/cpuinfo."""
    in_vm = _run(["systemd-detect-virt"]).strip() not in ("", "none")
    if arch in ("x86_64", "i686", "i386"):
        virt = lscpu_virt or ("VT-x" if "vmx" in flags else "AMD-V" if "svm" in flags else "")
        hint = "turn on VT-x/AMD-V in the firmware"
    elif arch == "aarch64" or arch.startswith("arm"):
        # KVM on ARM needs the bootloader to start the kernel at EL2
        log = _run(["dmesg"]) if not kvm else ""
        virt = "yes" if kvm or re.search(r"kvm.*(Hyp|VHE) mode initiali[sz]ed", log, re.I) else ""
        if re.search(r"HYP mode not available", log, re.I):
            hint = "the bootloader didn't start the kernel in EL2, so it can't use the hypervisor"
        else:
            hint = "the kernel has no KVM support, or the bootloader didn't start it in EL2"
    elif arch.startswith("riscv"):
        virt = "yes (H extension)" if _riscv_h() else ""
        hint = "load the kvm module (modprobe kvm)" if virt else "this processor has no H (hypervisor) extension"
    else:
        virt, hint = lscpu_virt, "the kernel has no KVM support"
    if in_vm and not kvm:
        hint = "ThothNAS runs in a VM: turn on nested virtualization on its host"
    return virt, "" if kvm else hint


def kvm_hint() -> str:
    """Why /dev/kvm is missing, for other pages (MicroVMs); "" when it's there."""
    kvm = os.path.exists("/dev/kvm")
    return _virt(os.uname().machine, "", set(), kvm)[1]


def _cpu():
    f = _lscpu()
    first = lambda k: (f.get(k) or [""])[0]
    flags = set(" ".join(f.get("Flags", [])).split())
    freq = psutil.cpu_freq()
    max_mhz = max((float(v) for v in f.get("CPU max MHz", []) if re.match(r"^[\d.]+$", v)), default=0)
    kvm = os.path.exists("/dev/kvm")
    virt, kvm_hint = _virt(os.uname().machine, first("Virtualization"), flags, kvm)
    return {
        "model": " + ".join(dict.fromkeys(v for v in f.get("Model name", []) if v and v != "-")),
        "vendor": first("Vendor ID"),
        "sockets": first("Socket(s)"),
        "cores": psutil.cpu_count(logical=False) or 0,
        "threads": psutil.cpu_count() or 0,
        "mhz_now": round(freq.current) if freq else 0,
        "mhz_max": round(max_mhz) or (round(freq.max) if freq and freq.max else 0),
        "governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "cache": ", ".join(f"{k.replace(' cache', '')} {first(k)}" for k in ("L2 cache", "L3 cache") if first(k)),
        "virt": virt,
        "kvm": kvm,
        "kvm_hint": kvm_hint,
        "aes": "aes" in flags,
    }


def _dimms():
    """Memory slots from dmidecode, when it's installed (x86 only)."""
    out, cur = [], None
    for line in _run(["dmidecode", "-t", "17"]).splitlines():
        if line.startswith("Memory Device"):
            cur = {}
            out.append(cur)
        elif cur is not None and ":" in line and line.startswith("\t") and not line.startswith("\t\t"):
            k, v = line.strip().split(":", 1)
            cur[k] = v.strip()
    slots = []
    for d in out:
        size = d.get("Size", "")
        empty = not size or size.startswith("No Module")
        slots.append({
            "slot": d.get("Locator", ""),
            "size": "" if empty else size,
            "type": "" if empty else d.get("Type", ""),
            "speed": "" if empty else (d.get("Configured Memory Speed") or d.get("Speed", "")),
            "maker": "" if empty else d.get("Manufacturer", ""),
            "part": "" if empty else d.get("Part Number", ""),
        })
    return slots


def _memory():
    ecc = ""
    if glob.glob("/sys/devices/system/edac/mc/mc*"):
        ecc = "on"     # an EDAC driver only loads for a memory controller doing ECC
    else:
        m = re.search(r"Error Correction Type:\s*(.+)", _run(["dmidecode", "-t", "16"]))
        if m:
            ecc = "off" if m.group(1).strip() in ("None", "Unknown") else m.group(1).strip()
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    return {"total": vm.total, "swap": sw.total, "ecc": ecc,
            "dimms": _dimms(), "have_dmidecode": bool(shutil.which("dmidecode"))}


_pci_names = {}


def _lspci():
    """lspci -mm rows split into fields: slot, class, vendor, device, ..."""
    out = []
    for line in _run(["lspci", "-mm", "-D"]).splitlines():
        try:
            p = shlex.split(line)
        except ValueError:
            continue
        if len(p) >= 4:
            out.append(p)
    return out


def _pci_name(addr) -> str:
    """A PCI device's name from lspci, or its vendor:device IDs."""
    if not _pci_names:
        _pci_names.update({p[0]: f"{p[2]} {p[3]}" for p in _lspci()} or {"": ""})
    if addr not in _pci_names:
        ids = [_read(f"/sys/bus/pci/devices/{addr}/{k}").replace("0x", "") for k in ("vendor", "device")]
        _pci_names[addr] = ":".join(ids) if all(ids) else ""
    return _pci_names[addr]


def _pci_parent(path) -> str:
    """The last PCI device on a /sys device path: the controller something hangs off."""
    addrs = [p for p in path.split("/") if PCI_RE.match(p)]
    return addrs[-1] if addrs else ""


def _usb_speed(path) -> str:
    """USB speed of the nearest USB device up a /sys path."""
    while path.startswith("/sys/devices/"):
        mbps = _read(os.path.join(path, "speed"))
        if mbps and os.path.exists(os.path.join(path, "idVendor")):
            return _fmt_mbps(mbps)
        path = os.path.dirname(path)
    return ""


def _fmt_mbps(mbps) -> str:
    try:
        v = float(mbps)
    except ValueError:
        return ""
    return f"{v / 1000:g} Gb/s" if v >= 1000 else f"{v:g} Mb/s"


def _sata_link(path, dev):
    """(current, max) SATA link speed: smartctl knows both, sysfs only the current."""
    cur = mx = ""
    # -n standby so a sleeping disk isn't woken just to show this page
    m = re.search(r"SATA Version is:.*?([\d.]+ Gb/s)(?: \(current: ([\d.]+ Gb/s)\))?",
                  _run(["smartctl", "-i", "-n", "standby", f"/dev/{dev}"]))
    if m:
        mx, cur = m.group(1), m.group(2) or m.group(1)
    if not cur:
        ata = re.search(r"^(.*/ata\d+)/", path)
        for f in glob.glob(f"{ata.group(1)}/link*/ata_link/*/sata_spd") if ata else []:
            spd = _read(f)
            if spd and spd != "<unknown>":
                cur = spd.replace("Gbps", "Gb/s")
                break
    return cur, mx


def _pcie_link(addr):
    p = f"/sys/bus/pci/devices/{addr}"
    speed = lambda k: re.sub(r"\s*PCIe$", "", _read(f"{p}/{k}"))
    cur, mx = speed("current_link_speed"), speed("max_link_speed")
    cw, mw = _read(f"{p}/current_link_width"), _read(f"{p}/max_link_width")
    return (f"{cur} x{cw}" if cur and cw else cur), (f"{mx} x{mw}" if mx and mw else mx)


def disks() -> list:
    """Every disk with its link, controller and temperature, without waking one."""
    try:
        devs = json.loads(_run(["lsblk", "-J", "-b", "-d", "-o",
                                "NAME,MODEL,SERIAL,SIZE,ROTA,TRAN,TYPE,HCTL,REV"]) or "{}").get("blockdevices", [])
    except ValueError:
        devs = []
    out = []
    for d in devs:
        # zvols, zram, nbd and the like are disks to lsblk but have no device behind them
        if d.get("type") != "disk" or not os.path.exists(f"/sys/block/{d['name']}/device"):
            continue
        path = os.path.realpath(f"/sys/block/{d['name']}/device")
        tran = (d.get("tran") or "").lower()
        cur = mx = ""
        if d["name"].startswith("nvme"):
            tran = "nvme"
            ctrl = _pci_parent(path)
            cur, mx = _pcie_link(ctrl) if ctrl else ("", "")
        elif tran == "sata":
            cur, mx = _sata_link(path, d["name"])
        elif tran == "usb":
            cur = _usb_speed(path)
        elif d["name"].startswith("vd"):
            tran = "virtio"
        ata = re.search(r"/ata(\d+)/", path)
        ctrl = _pci_parent(path)
        temp = disktemp.read(f"/dev/{d['name']}")
        out.append({
            "name": d["name"], "model": (d.get("model") or "").strip(), "serial": d.get("serial") or "",
            "size": int(d.get("size") or 0), "rotational": bool(d.get("rota")) and tran != "nvme",
            "bus": tran, "firmware": d.get("rev") or "",
            "port": f"ATA port {ata.group(1)}" if ata else "",
            "controller": _pci_name(ctrl) if ctrl else "", "controller_addr": ctrl,
            "link": cur, "link_max": mx, "temp": temp["temp"], "asleep": temp["asleep"],
        })
    return out


def _max_link_mode(iface) -> str:
    """Fastest supported link mode from ethtool, e.g. 2500baseT/Full."""
    out = _run(["ethtool", iface])
    m = re.search(r"Supported link modes:(.*?)\n\s*Supported pause", out, re.S)
    best = 0
    for mode in re.findall(r"(\d+)base", m.group(1)) if m else []:
        best = max(best, int(mode))
    return _fmt_mbps(str(best)) if best else ""


def _nics():
    out = []
    for iface in sorted(os.listdir("/sys/class/net")):
        base = f"/sys/class/net/{iface}"
        if not os.path.exists(f"{base}/device"):
            continue    # bridges, VPNs, containers: no hardware behind them
        path = os.path.realpath(f"{base}/device")
        state = _read(f"{base}/operstate")
        speed = _read(f"{base}/speed") if state == "up" else ""
        ctrl = _pci_parent(path)
        out.append({
            "name": iface,
            "kind": "Wi-Fi" if os.path.exists(f"{base}/wireless") else "Ethernet",
            "driver": os.path.basename(os.path.realpath(f"{path}/driver")) if os.path.exists(f"{path}/driver") else "",
            "mac": _read(f"{base}/address"), "mtu": _read(f"{base}/mtu"), "state": state,
            "speed": _fmt_mbps(speed) if speed.isdigit() else "",
            "duplex": _read(f"{base}/duplex") if speed.isdigit() else "",
            "max_speed": _max_link_mode(iface),
            "controller": _pci_name(ctrl) if ctrl else ("USB " + _usb_speed(path) if "/usb" in path else ""),
        })
    return out


# NPUs (AI accelerators). Each is found from the hardware itself (device tree,
# PCI or USB) rather than from a driver, so one without a driver still shows,
# with the driver it needs.
NPU_DT_RE = re.compile(r"(^|[,-])(npu|rknpu|rknn(-core)?|ethos-u\d+)$|-npu$|-rknn-core$|-rknpu$")
NPU_PCI = {"1ac1:089a": "Google Coral Edge TPU", "1e60:2864": "Hailo-8",
           "1022:1502": "AMD NPU (XDNA)", "1022:17f0": "AMD NPU (XDNA 2)"}
NPU_USB = {"1a6e:089a": "Google Coral USB Edge TPU", "18d1:9302": "Google Coral USB Edge TPU"}
# Driver to suggest when none is loaded, by DT vendor prefix or PCI vendor ID
NPU_DRIVER_HINT = {
    "rockchip": "rocket, in Linux 6.18 and later",
    "8086": "intel_vpu, in Linux 6.3 and later, plus the NPU firmware",
    "1022": "amdxdna, in Linux 6.14 and later",
    "1ac1": "apex, from Google's gasket-dkms package",
    "1e60": "hailo_pci, from Hailo's driver package",
    "fsl": "ethosu, in Linux 6.19 and later",
    "arm": "ethosu, in Linux 6.19 and later",
}
# sysfs class directories under a device that hold the node programs open
NPU_NODE_CLASSES = {"accel": "/dev/accel/{}", "apex": "/dev/{}", "hailo_chardev": "/dev/{}"}


def _driver(path) -> str:
    drv = os.path.join(path, "driver")
    return os.path.basename(os.path.realpath(drv)) if os.path.exists(drv) else ""


def _npu_nodes(path):
    """Device nodes a driver made for the device at a /sys path."""
    out = []
    for cls, fmt in NPU_NODE_CLASSES.items():
        for d in sorted(glob.glob(f"{path}/{cls}/*")):
            out.append(fmt.format(os.path.basename(d)))
    # Rockchip's own rknpu driver is a DRM device: only the render node is used
    out += [f"/dev/dri/{os.path.basename(d)}" for d in sorted(glob.glob(f"{path}/drm/renderD*"))]
    return out


def _node_group(node) -> str:
    """Group that may open a node: containers need it too."""
    try:
        import grp
        return grp.getgrgid(os.stat(node).st_gid).gr_name
    except (OSError, KeyError):
        return ""


def _dt_npus():
    """NPUs in the device tree, one entry per kind with its cores counted.
    On ARM boards they are often listed but turned off until an overlay or
    the firmware enables them."""
    base = "/sys/firmware/devicetree/base"
    if not os.path.isdir(base):
        return []
    # DT node -> platform device, so we can tell which have a driver
    bound = {}
    for dev in glob.glob("/sys/bus/platform/devices/*"):
        if os.path.exists(f"{dev}/of_node"):
            bound[os.path.realpath(f"{dev}/of_node")] = os.path.realpath(dev)
    groups = {}
    # NPUs sit at the top of the tree or one level down (under soc@... on most SoCs)
    for node in glob.glob(f"{base}/*/") + glob.glob(f"{base}/*/*/"):
        node = node.rstrip("/")
        compat = [c for c in _read(f"{node}/compatible").split("\x00") if c]
        if not compat or not any(NPU_DT_RE.search(c) for c in compat):
            continue
        status = _read(f"{node}/status") or "okay"
        g = groups.setdefault(compat[0], {"compat": compat[0], "cores": 0, "on": 0, "devs": []})
        g["cores"] += 1
        if status in ("okay", "ok"):
            g["on"] += 1
            if node in bound:
                g["devs"].append(bound[node])
    out = []
    for g in groups.values():
        vendor = g["compat"].split(",")[0]
        drivers = sorted({_driver(d) for d in g["devs"]} - {""})
        nodes = [n for d in g["devs"] for n in _npu_nodes(d)]
        out.append({"name": _dt_npu_name(g["compat"]), "bus": "Built in", "cores": g["cores"],
                    "driver": ", ".join(drivers), "nodes": nodes,
                    "state": "off" if not g["on"] else ("ready" if drivers else "no-driver"),
                    "hint": NPU_DRIVER_HINT.get(vendor, "")})
    return out


DT_VENDORS = {"fsl": "NXP", "arm": "Arm", "mediatek": "MediaTek", "ti": "TI", "starfive": "StarFive"}


def _dt_npu_name(compat) -> str:
    """'rockchip,rk3588-rknn-core' -> 'Rockchip RK3588 NPU'."""
    vendor, _x, model = compat.partition(",")
    ethos = re.search(r"ethos-(u\d+)", model)
    soc = re.match(r"([a-z]+\d+[a-z]*)-", model)
    return " ".join(filter(None, [DT_VENDORS.get(vendor, vendor.capitalize()),
                                  "Ethos-" + ethos.group(1).upper() if ethos else soc.group(1).upper() if soc else "",
                                  "NPU"]))


def _pci_npus():
    out = []
    for dev in sorted(glob.glob("/sys/bus/pci/devices/*")):
        addr = os.path.basename(dev)
        ids = ":".join(_read(f"{dev}/{k}").replace("0x", "") for k in ("vendor", "device"))
        # Class 0x12 is "processing accelerator", which is what most NPUs report
        if ids not in NPU_PCI and not _read(f"{dev}/class").startswith("0x12"):
            continue
        drv = _driver(dev)
        out.append({"name": NPU_PCI.get(ids) or _pci_name(addr) or ids, "bus": f"PCIe {addr}", "cores": 0,
                    "driver": drv, "nodes": _npu_nodes(dev), "state": "ready" if drv else "no-driver",
                    "hint": NPU_DRIVER_HINT.get(ids.split(":")[0], "")})
    return out


def _usb_npus():
    out = []
    for dev in sorted(glob.glob("/sys/bus/usb/devices/*")):
        ids = f"{_read(f'{dev}/idVendor')}:{_read(f'{dev}/idProduct')}"
        if ids in NPU_USB:
            # Needs no kernel driver: the Edge TPU runtime talks to it over USB
            out.append({"name": NPU_USB[ids], "bus": "USB " + _fmt_mbps(_read(f"{dev}/speed")), "cores": 0,
                        "driver": "", "nodes": [], "state": "usb", "hint": ""})
    return out


def _npus():
    out = _dt_npus() + _pci_npus() + _usb_npus()
    # The rocket driver puts its accel node on a device of its own (rknn) that
    # gathers the cores, not under any core, so give unclaimed nodes to a
    # built-in NPU that has a driver but no node.
    claimed = {n for x in out for n in x["nodes"]}
    spare = [f"/dev/accel/{os.path.basename(a)}" for a in sorted(glob.glob("/sys/class/accel/accel*"))]
    spare = [n for n in spare if n not in claimed]
    for x in out:
        if spare and x["bus"] == "Built in" and x["state"] == "ready" and not x["nodes"]:
            x["nodes"], spare = spare, []
    for x in out:
        x["nodes"] = [{"path": n, "group": _node_group(n)} for n in x["nodes"]]
    return out


def _pci():
    """Every PCI device, when lspci is installed; None means it isn't."""
    if not shutil.which("lspci"):
        return None
    out = []
    for p in _lspci():
        drv = f"/sys/bus/pci/devices/{p[0]}/driver"
        lcur, lmax = _pcie_link(p[0])
        out.append({"addr": p[0], "class": p[1], "vendor": p[2], "device": p[3],
                    "driver": os.path.basename(os.path.realpath(drv)) if os.path.exists(drv) else "",
                    "link": lcur, "link_max": lmax})
    return out


def _usb():
    """USB devices except root hubs, when lsusb is installed; None means it isn't."""
    if not shutil.which("lsusb"):
        return None
    speeds = {}
    for d in glob.glob("/sys/bus/usb/devices/*"):
        bus, dev = _read(f"{d}/busnum"), _read(f"{d}/devnum")
        if bus and dev:
            speeds[(int(bus), int(dev))] = _fmt_mbps(_read(f"{d}/speed"))
    out = []
    for line in _run(["lsusb"]).splitlines():
        m = re.match(r"Bus (\d+) Device (\d+): ID ([0-9a-f]{4}:[0-9a-f]{4})\s*(.*)", line)
        if not m or "root hub" in m.group(4):
            continue
        out.append({"bus": int(m.group(1)), "device": int(m.group(2)), "id": m.group(3),
                    "name": m.group(4), "speed": speeds.get((int(m.group(1)), int(m.group(2))), "")})
    return out


@hardware_bp.route("/")
@login_required
def index():
    return render_template("hardware/index.html")


@hardware_bp.route("/api/info")
@login_required
def info():
    _pci_names.clear()   # a card may have been swapped since the last look
    return jsonify({"have_smartctl": bool(shutil.which("smartctl")), "system": _system(), "cpu": _cpu(), "memory": _memory(), "disks": disks(),
                    "nics": _nics(), "npus": _npus(), "pci": _pci(), "usb": _usb()})
