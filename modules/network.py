#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Network: what the network looks like (interfaces, gateways, DNS and which
program manages them); host name, DNS servers, time zone and time servers;
entries of ThothNAS's own in /etc/hosts (between HOSTS_BEGIN and HOSTS_END);
and, once ThothNAS takes over the network, its interfaces, bridges, bonds and
VLANs.

DNS servers are set through systemd-resolved, with a drop-in file ThothNAS
owns (RESOLVED_DROPIN); with another resolver in charge they are shown but
not changed. The time is kept by chrony (the chrony feature, which replaces
systemd-timesyncd), with the time servers and who it serves the time to in
files of ThothNAS's own (CHRONY_SOURCES, CHRONY_SERVE).

Interfaces are set up with netplan and systemd-networkd, in NETPLAN_FILE.
ThothNAS only takes over when asked: the current setup is imported as the
starting point, and the files it replaces are kept in ORIGINAL. Edits are
saved in network_ifaces and applied together, because some only work
together (a bridge taking over a NIC's address). Every apply can cut off the
browser, so it's undone by tn-network-rollback unless confirmed in time, as
with Settings › Server. What the import can't carry over is listed first
(modules/netlosses.py), and a netplan file edited by hand isn't replaced
without asking.

Where NetworkManager sets up the network there's nothing to take over:
the same rows are read from its profiles (modules/networkmanager.py), and
an edit is staged in network_ifaces only until it's applied.
"""

import configparser
import difflib
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from datetime import datetime

import psutil
import yaml
from flask import Blueprint, jsonify, render_template, request, session

from ansible_runner import run_playbook
from auth import login_required
from config import load_config
from db import get_db
from features import BIN_DIR, Feature, container, container_name, is_installed, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import netlosses, networkmanager as nm, svc
from modules.settings import ON_TIME
from tasks import start_task, task_response

network_bp = Blueprint("network", __name__)

PREFIX = "network_"
DEFAULTS = {"dns": "", "search": "", "ntp": ""}
HOSTS = "/etc/hosts"
# ThothNAS's own entries in /etc/hosts sit between these lines
HOSTS_BEGIN = "# BEGIN ThothNAS hosts (Network page)"
HOSTS_END = "# END ThothNAS hosts"
# Underscores show up in names on real networks, so /etc/hosts gets them too
HOSTS_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
RESOLVED_DROPIN = "/etc/systemd/resolved.conf.d/thothnas.conf"
LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
HOSTNAME_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
NETPLAN_FILE = "/etc/netplan/10-thothnas.yaml"
STATE_DIR = "/var/lib/thothnas/network"
PENDING = os.path.join(STATE_DIR, "pending.json")
BEFORE = os.path.join(STATE_DIR, "before")
# The files ThothNAS replaced when it took over, kept for good
ORIGINAL = os.path.join(STATE_DIR, "original")
# A hand-edited netplan file that applying the page's settings replaced
EDITED = os.path.join(STATE_DIR, "edited-by-hand.yaml")
CLOUD_CFG = "/etc/cloud/cloud.cfg.d/99-thothnas-network.cfg"
ROLLBACK_UNIT = "thothnas-network-rollback"
ROLLBACK_SECONDS = 120
# Taking over installs a package first
TAKEOVER_SECONDS = 300
IFACE_KINDS = ("ethernet", "wifi", "bridge", "bond", "vlan")
BOND_MODES = ("active-backup", "802.3ad", "balance-alb", "balance-tlb", "balance-rr", "balance-xor", "broadcast")
IPV4_MODES = ("dhcp", "static", "none")
IPV6_MODES = ("auto", "dhcp", "static", "off")
# Linux allows 15 characters
IFNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,14}$")
IFACE_FIELDS = ("name", "kind", "members", "vlan_id", "vlan_link", "bond_mode", "stp", "ipv4", "addresses4",
                "gateway4", "ipv6", "addresses6", "gateway6", "mtu", "wol", "wifi", "uuid", "mac")
# What the interface form sets; a Wi-Fi card's networks are saved on their own,
# uuid is the NetworkManager profile a row came from, and mac is set on a card
# whose name the settings give it (import_current)
EDIT_FIELDS = tuple(k for k in IFACE_FIELDS if k not in ("wifi", "uuid", "mac"))
# Wi-Fi security: WPA2 (and WPA2/WPA3 mixed) personal, WPA3 only, open
WIFI_SECURITY = ("psk", "sae", "none")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
HEX_PSK_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
# Shown instead of a Wi-Fi password in the netplan preview
PASSWORD_MASK = "********"
# Interface kinds as the page names them
KINDS = {"bridge": "Bridge", "bond": "Bond", "vlan": "VLAN", "wireguard": "WireGuard", "veth": "Virtual",
         "tun": "Tunnel", "macvlan": "Virtual", "macvtap": "Virtual", "dummy": "Virtual", "vxlan": "VXLAN"}


def _run(*cmd, timeout=15):
    return svc.capture(cmd, timeout=timeout)


def _write(path, text) -> bool:
    return svc.write_file(path, text, 0o644, makedirs=True)


def _names(text) -> list:
    return [n for n in re.split(r"[\s,]+", text or "") if n]


# --- What's there ---

def _sysfs(name, attr):
    try:
        with open(f"/sys/class/net/{name}/{attr}") as f:
            return f.read().strip()
    except OSError:
        return ""


def interfaces() -> list:
    rc, out, _x = _run("ip", "-j", "-d", "addr", "show")
    try:
        links = json.loads(out) if rc == 0 else []
    except ValueError:
        links = []
    result = []
    for link in links:
        name = link.get("ifname", "")
        if name == "lo" or link.get("link_type") == "loopback":
            continue
        info = link.get("linkinfo") or {}
        kind, data = info.get("info_kind", ""), info.get("info_data") or {}
        physical = os.path.exists(f"/sys/class/net/{name}/device") and not kind
        wireless = os.path.exists(f"/sys/class/net/{name}/wireless")
        speed = _sysfs(name, "speed")
        driver = ""
        if physical:
            driver = os.path.basename(os.path.realpath(f"/sys/class/net/{name}/device/driver"))
        result.append({
            "name": name,
            "kind": "Wi-Fi" if wireless else "Ethernet" if physical else KINDS.get(kind, "Virtual"),
            "physical": physical,
            "up": link.get("operstate") == "UP" or (link.get("operstate") == "UNKNOWN" and "UP" in link.get("flags", [])),
            # -1 or an error while the link is down
            "speed": int(speed) if speed.isdigit() and int(speed) > 0 else None,
            "duplex": _sysfs(name, "duplex") if speed.isdigit() else "",
            "mtu": link.get("mtu"),
            "mac": link.get("address", ""),
            "driver": driver,
            "master": link.get("master", ""),
            # For importing the setup: a VLAN's ID and parent, a bond's mode, a bridge's STP
            "vlan_id": data.get("id") if kind == "vlan" else None,
            "link": link.get("link", ""),
            "bond_mode": data.get("mode", "") if kind == "bond" else "",
            "stp": bool(data.get("stp_state")) if kind == "bridge" else False,
            "addresses": [{"address": a["local"], "prefix": a.get("prefixlen"), "family": a.get("family"),
                           "dynamic": bool(a.get("dynamic"))}
                          for a in link.get("addr_info", []) if a.get("scope") != "link"],
        })
    return result


def gateways() -> list:
    out = []
    for fam in ("-4", "-6"):
        rc, text, _x = _run("ip", "-j", fam, "route", "show", "default")
        try:
            out += [{"gateway": r.get("gateway", ""), "dev": r.get("dev", "")}
                    for r in (json.loads(text) if rc == 0 and text.strip() else []) if r.get("gateway")]
        except ValueError:
            pass
    return out


def _resolved() -> bool:
    return svc.active("systemd-resolved")


def dns_in_use() -> dict:
    """DNS servers and search domains in use, per link where resolved knows."""
    servers, search = [], []
    if _resolved():
        _x, out, _x = _run("resolvectl", "dns")
        for line in out.splitlines():
            where, _sep, values = line.partition(":")
            for v in values.split():
                servers.append({"server": v, "from": "" if where.strip() == "Global" else re.sub(r"^Link \d+ \((.*)\)$", r"\1", where.strip())})
        _x, out, _x = _run("resolvectl", "domain")
        search = sorted({d for line in out.splitlines() for d in line.partition(":")[2].split() if d != "~."})
    else:
        try:
            with open("/etc/resolv.conf") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        servers.append({"server": parts[1], "from": ""})
                    elif parts and parts[0] in ("search", "domain"):
                        search += parts[1:]
        except OSError:
            pass
    return {"servers": servers, "search": search}


def manager() -> str:
    """Which program sets up the network, in words."""
    if container():
        return _("the host (%(container)s)", container=container_name())
    nm, networkd = svc.active("NetworkManager"), svc.active("systemd-networkd")
    if any(f.endswith((".yaml", ".yml")) for f in _listdir("/etc/netplan")):
        return f"netplan, with {'NetworkManager' if nm and not networkd else 'systemd-networkd'}"
    if nm:
        return "NetworkManager"
    if _ifupdown():
        return "ifupdown (/etc/network/interfaces)"
    if networkd:
        return "systemd-networkd"
    return "unknown"


def _listdir(path):
    try:
        return os.listdir(path)
    except OSError:
        return []


def _ifupdown() -> bool:
    files = ["/etc/network/interfaces"] + [os.path.join("/etc/network/interfaces.d", f)
                                           for f in _listdir("/etc/network/interfaces.d")]
    for path in files:
        try:
            with open(path) as f:
                if any(re.match(r"^\s*iface\s+(?!lo\s)", line) for line in f):
                    return True
        except OSError:
            pass
    return False


# --- Host name ---

def _hosts_names():
    """The names on /etc/hosts' 127.0.1.1 line, which names this machine on Debian and Ubuntu."""
    try:
        with open(HOSTS) as f:
            for line in f:
                parts = line.split("#", 1)[0].split()
                if parts and parts[0] == "127.0.1.1":
                    return parts[1:]
    except OSError:
        pass
    return []


def host() -> dict:
    name = socket.gethostname()
    fqdn = next((n for n in _hosts_names() if "." in n and n.split(".", 1)[0] == name), "")
    return {"hostname": name, "domain": fqdn.split(".", 1)[1] if fqdn else "",
            "mdns": f"{name}.local" if svc.active("avahi-daemon") else ""}


def set_host(name, domain) -> str:
    """Set the host name and the 127.0.1.1 line in /etc/hosts; "" or an error."""
    rc, _x, err = _run("hostnamectl", "set-hostname", name)
    if rc:
        return err.strip() or "hostnamectl failed"
    line = f"127.0.1.1\t{name}.{domain} {name}" if domain else f"127.0.1.1\t{name}"
    try:
        with open(HOSTS) as f:
            lines = f.read().splitlines()
    except OSError:
        lines = []
    for i, l in enumerate(lines):
        if l.split("#", 1)[0].split()[:1] == ["127.0.1.1"]:
            lines[i] = line
            break
    else:
        lines.append(line)
    _write(HOSTS, "\n".join(lines) + "\n")
    # Avahi announces the name it had at start
    if svc.active("avahi-daemon"):
        _run("systemctl", "restart", "avahi-daemon")
    return ""


# --- Hosts file ---

def _host_rows() -> list:
    with get_db() as db:
        return [dict(r) for r in db.execute("SELECT * FROM network_hosts ORDER BY id")]


def _hosts_lines():
    try:
        with open(HOSTS) as f:
            return f.read().splitlines()
    except OSError:
        return []


def hosts_others() -> list:
    """The entries in /etc/hosts outside ThothNAS's block, shown but left alone."""
    out, inside = [], False
    for line in _hosts_lines():
        s = line.strip()
        if s in (HOSTS_BEGIN, HOSTS_END):
            inside = s == HOSTS_BEGIN
            continue
        parts = line.split("#", 1)[0].split()
        if not inside and len(parts) > 1:
            out.append({"address": parts[0], "names": " ".join(parts[1:])})
    return out


def hosts_overwritten() -> str:
    """cloud-init writes /etc/hosts again at each boot when manage_etc_hosts is on."""
    for path in ["/etc/cloud/cloud.cfg"] + sorted(glob.glob("/etc/cloud/cloud.cfg.d/*.cfg")):
        try:
            with open(path) as f:
                if re.search(r"^\s*manage_etc_hosts:\s*(true|localhost|template)\b", f.read(), re.M | re.I):
                    return "cloud-init"
        except OSError:
            pass
    return ""


def apply_hosts(write=lambda s: None) -> int:
    """Write the saved entries between the markers in /etc/hosts, leaving every other line alone."""
    keep, inside = [], False
    for line in _hosts_lines():
        s = line.strip()
        if s in (HOSTS_BEGIN, HOSTS_END):
            inside = s == HOSTS_BEGIN
            continue
        if not inside:
            keep.append(line)
    # The blank line before the block goes with it
    while keep and not keep[-1].strip():
        keep.pop()
    rows = _host_rows()
    if rows:
        block = [f"{r['address']}\t{r['names']}" + (f"\t# {r['comment']}" if r["comment"] else "") for r in rows]
        keep += ([""] if keep else []) + [HOSTS_BEGIN] + block + [HOSTS_END]
    text = "\n".join(keep) + "\n"
    try:
        try:
            _write(HOSTS, text)
            os.chmod(HOSTS, 0o644)
        except OSError:
            # A container's /etc/hosts can be a bind mount, which can't be replaced
            with open(HOSTS, "w") as f:
                f.write(text)
    except OSError as e:
        write(f"/etc/hosts: {e}\n")
        return 1
    return 0


def host_values(d, host_id=None) -> dict | str:
    """A hosts entry from the form, or what's wrong with it."""
    try:
        address = str(ipaddress.ip_address(str(d.get("address", "")).strip()))
    except ValueError:
        return _("address: an IPv4 or IPv6 address, such as 192.168.1.20")
    if address == "127.0.1.1":
        return "127.0.1.1 names this NAS; set it with Host name above"
    names = _names(str(d.get("names", "")).lower())
    if not names or len(names) > 16:
        return _("names: one or more host names, separated by spaces")
    for n in names:
        if len(n) > 253 or not all(HOSTS_LABEL_RE.match(p) for p in n.split(".")):
            return _("%(n)s isn't a host name: use letters, numbers, dashes and dots, such as printer or printer.home.arpa", n=n)
    comment = re.sub(r"\s+", " ", str(d.get("comment", ""))).strip()
    if len(comment) > 200:
        return _("note: up to 200 characters")
    with get_db() as db:
        for r in db.execute("SELECT id, names FROM network_hosts"):
            used = set(names) & set(r["names"].split())
            if r["id"] != host_id and used:
                return _("%(name)s is already in another entry", name=used.pop())
    return {"address": address, "names": " ".join(dict.fromkeys(names)), "comment": comment}


# --- DNS ---

def _nm_dns() -> bool:
    """Whether the DNS servers can be set through NetworkManager, without resolved."""
    return nm.running() and nm.writes_dns()


def apply_dns(write=lambda s: None) -> int:
    """Write the resolved drop-in from the saved servers; none means the
    servers from DHCP or the network configuration."""
    s = svc.settings(PREFIX, DEFAULTS)
    servers, search = _names(s["dns"]), _names(s["search"])
    if not _resolved():
        if _nm_dns():
            return nm.apply_dns(servers, search, write)
        if servers or search:
            write("systemd-resolved isn't running, so the DNS servers weren't set\n")
        return 0
    if servers or search:
        # "~." sends every lookup to these servers instead of those from DHCP
        domains = " ".join(search + (["~."] if servers else []))
        _write(RESOLVED_DROPIN, "# Written by ThothNAS\n[Resolve]\n" + (f"DNS={' '.join(servers)}\n" if servers else "")
               + f"Domains={domains}\n")
    elif os.path.exists(RESOLVED_DROPIN):
        os.remove(RESOLVED_DROPIN)
    rc, _x, err = _run("systemctl", "restart", "systemd-resolved")
    if rc:
        write(err)
    return rc


# --- Time ---

CHRONY_CONF = "/etc/chrony/chrony.conf"
CHRONY_SOURCES = "/etc/chrony/sources.d/thothnas.sources"
CHRONY_SERVE = "/etc/chrony/conf.d/thothnas.conf"
# chrony.conf lines that make chrony read those files (Debian's and Ubuntu's
# have them; an edited one may not)
CHRONY_INCLUDES = ("sourcedir /etc/chrony/sources.d", "confdir /etc/chrony/conf.d")
# Written when ThothNAS used systemd-timesyncd
OLD_TIMESYNCD_DROPIN = "/etc/systemd/timesyncd.conf.d/thothnas.conf"
# Serving the time to other machines (modules/listen.py, firewall.py)
SERVE_PREFIX = "timeserver_"
SERVE_DEFAULTS = {"enabled": "0", "listen": ""}
# Time daemons: unit, label
CLIENTS = (("chrony", "chrony"), ("systemd-timesyncd", "systemd-timesyncd"), ("ntpsec", "NTPsec"),
           ("ntp", "ntpd"), ("openntpd", "OpenNTPD"))
# Packages of time daemons someone chose instead of chrony, which installing
# chrony would remove (systemd-timesyncd is just the default, so it goes)
CHOSEN_CLIENTS = (("ntpsec", "NTPsec"), ("ntp", "ntpd"), ("openntpd", "OpenNTPD"))


def _chosen_client() -> str:
    for pkg, label in CHOSEN_CLIENTS:
        rc, out, _x = _run("dpkg-query", "-W", "-f=${db:Status-Abbrev}", pkg)
        if rc == 0 and out.startswith("ii"):
            return label
    return ""


def _chrony_unavailable() -> str:
    other = _chosen_client()
    return _("%(other)s is installed and keeps the time here; remove it first to use chrony", other=other) if other else ""


CHRONY = register(Feature(
    id="chrony", name=N_("Time sync (chrony)"), section=N_("Network"), icon="fa fa-clock",
    description=N_("Keep the clock right from time servers you choose, and let other machines on the network "
                   "set their clocks from this NAS."),
    packages=["chrony"],
    services=["chrony"],
    install_recommends=False,
    install_note=N_("Replaces systemd-timesyncd, if it's installed."),
    lives_on=N_("Network"),
    host_only=N_("the clock, which belongs to the host"),
    unavailable=_chrony_unavailable,
    post_install="network/chrony.yml",
))


def _ntp_client() -> str:
    return next((label for unit, label in CLIENTS if svc.active(unit)), "")


def time_state() -> dict:
    _x, out, _x = _run("timedatectl", "show")
    t = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    client = _ntp_client()
    server = ""
    if client == "chrony":
        # -n: a reverse lookup of each server can take seconds
        _x, out, _x = _run("chronyc", "-c", "-n", "tracking")
        server = (out.split(",") + [""])[1].strip()
        server = "" if server in ("127.127.1.1", "0.0.0.0") else server
    chrony = is_installed("chrony")
    return {"timezone": t.get("Timezone", ""), "ntp": t.get("NTP") == "yes",
            "synchronized": t.get("NTPSynchronized") == "yes", "client": client,
            "chrony": chrony, "stopped": chrony and client != "chrony",
            "serve": svc.settings(SERVE_PREFIX, SERVE_DEFAULTS)["enabled"] == "1",
            "server": server, "now": datetime.now().astimezone().isoformat(timespec="seconds")}


def timezones() -> list:
    _x, out, _x = _run("timedatectl", "list-timezones")
    return out.split()


def _chrony_includes() -> bool:
    """Whether chrony.conf needed lines added."""
    try:
        with open(CHRONY_CONF) as f:
            text = f.read()
    except OSError:
        return False
    have = {" ".join(line.split()) for line in text.splitlines()}
    missing = [line for line in CHRONY_INCLUDES if line not in have]
    if missing:
        _write(CHRONY_CONF, text.rstrip("\n") + "\n\n# Added by ThothNAS, to read the files it writes\n"
               + "\n".join(missing) + "\n")
    return bool(missing)


def _put(path, text) -> bool:
    """Write the file, or remove it for None; whether that changed it."""
    try:
        with open(path) as f:
            if f.read() == text:
                return False
    except OSError:
        if text is None:
            return False
    if text is None:
        os.remove(path)
    else:
        _write(path, text)
    return True


def _source(name) -> str:
    # A pool name stands for several servers. prefer: chrony uses these
    # while they agree with the others, and the defaults stay as a fallback.
    kind = "pool" if "pool" in name.lower().split(".") else "server"
    return f"{kind} {name} iburst prefer\n"


def _serve_networks() -> list:
    """The networks of the interfaces chosen on the Network page; all of
    them (the firewall decides) when none are chosen."""
    names = svc.listen_names(SERVE_PREFIX)
    # Recorded, so the listen watcher rewrites this when an address changes
    svc.listen_addresses(SERVE_PREFIX)
    if not names:
        return ["all"]
    found = psutil.net_if_addrs()
    out = []
    for a in (a for n in names for a in found.get(n, [])):
        if a.family not in (socket.AF_INET, socket.AF_INET6) or not a.netmask or a.address.lower().startswith("fe80"):
            continue
        try:
            bits = bin(int(ipaddress.ip_address(a.netmask))).count("1")
            out.append(str(ipaddress.ip_interface(f"{a.address.split('%')[0]}/{bits}").network))
        except ValueError:
            continue
    return list(dict.fromkeys(out))


def apply_ntp(write=lambda s: None) -> int:
    """Write chrony's time servers and who it serves. Only what changed is
    applied: systemd stops starting a service restarted 5 times in 10
    seconds, and new time servers don't need a restart."""
    if os.path.exists(OLD_TIMESYNCD_DROPIN):
        os.remove(OLD_TIMESYNCD_DROPIN)
    servers = _names(svc.settings(PREFIX, DEFAULTS)["ntp"])
    serve = svc.settings(SERVE_PREFIX, SERVE_DEFAULTS)["enabled"] == "1"
    if not is_installed("chrony"):
        if servers or serve:
            write("chrony isn't installed, so the time settings weren't applied\n")
        return 0
    restart = _chrony_includes()
    sources = _put(CHRONY_SOURCES, "# Written by ThothNAS\n" + "".join(_source(s) for s in servers)
                   if servers else None)
    # No allow line (chosen interfaces without an address) serves nobody
    restart |= _put(CHRONY_SERVE, "# Written by ThothNAS\n" + "".join(f"allow {n}\n" for n in _serve_networks())
                    if serve else None)
    if not svc.active("chrony") or not (restart or sources):
        return 0
    if not restart:
        rc, _x, err = _run("chronyc", "reload", "sources", timeout=30)
        if rc == 0:
            return 0
        write(f"chronyc reload sources: {err.strip()}; restarting chrony\n")
    rc, _x, err = _run("systemctl", "restart", "chrony", timeout=60)
    if rc:
        write(err)
    return rc


def _apply_serve(task) -> int:
    return apply_ntp(task.write)


# --- Interfaces: taking over ---

# NetworkManager's units, which a take-over turns off when there's no desktop
NM_UNITS = ("NetworkManager", "NetworkManager-wait-online")
# Where netplan tells udev which cards aren't NetworkManager's
NM_DENY_RULES = "/run/udev/rules.d/90-netplan.rules"
NETWORKD_FILES = "/run/systemd/network/10-netplan-*.network"


def _desktop() -> bool:
    """Whether a desktop starts here, which needs NetworkManager (a server
    image such as Armbian's runs netplan with NetworkManager too)."""
    r = subprocess.run(["systemctl", "get-default"], capture_output=True, text=True)
    return r.stdout.strip() == "graphical.target" or os.path.exists("/etc/systemd/system/display-manager.service")


def _nm_only() -> str:
    if svc.active("NetworkManager") and not svc.active("systemd-networkd") and _desktop():
        return _("NetworkManager sets up the network here, and the Network page changes its settings directly")
    return ""


def _managed() -> bool:
    return svc.settings(PREFIX, {"managed": "0"})["managed"] == "1"


def backend() -> str:
    """Whose settings the page edits: "netplan" once ThothNAS took the network
    over, "nm" where NetworkManager runs it, or "" when it would be taken over."""
    if _managed():
        return "netplan"
    if not nm.running() or container():
        return ""
    return "nm" if nm.runs_network(interfaces(), gateways()) else ""


def _managed_in_use() -> str:
    return "ThothNAS manages the network; it needs netplan" if _managed() else ""


FEATURE = register(Feature(
    id="netplan", name=N_("Network settings"), section=N_("Network"), icon="fa fa-network-wired",
    description=N_("Set up network interfaces, bridges for virtual machines, bonds and VLANs on the Network page."),
    packages=["netplan.io"],
    install_recommends=False,
    lives_on=N_("Network"),
    host_only=N_("control of the network, which belongs to the host"),
    unavailable=_nm_only,
    in_use=_managed_in_use,
))


# --- Wi-Fi ---
# A Wi-Fi card is an interface row of kind "wifi"; its networks and country
# are JSON in the row's wifi column, written to netplan's wifis section, which
# systemd-networkd connects with wpa_supplicant (the wifi feature).

def _wifi_in_use() -> str:
    if _managed() and any(_wifi(r)["networks"] for r in _rows() if r["kind"] == "wifi"):
        return "ThothNAS connects to Wi-Fi with it"
    return ""


WIFI = register(Feature(
    id="wifi", name=N_("Wi-Fi"), section=N_("Network"), icon="fa fa-wifi",
    description=N_("Connect this NAS to a Wi-Fi network on the Network page."),
    packages=["wpasupplicant", "iw", "wireless-regdb"],
    install_recommends=False,
    lives_on=N_("Network › Wi-Fi"),
    host_only=N_("the Wi-Fi card, which belongs to the host"),
    in_use=_wifi_in_use,
))


def wifi_cards() -> set:
    return {i["name"] for i in interfaces() if i.get("kind") == "Wi-Fi"}


def _wifi(row) -> dict:
    """A row's Wi-Fi settings, whatever the column holds."""
    try:
        w = json.loads((row or {}).get("wifi") or "{}")
    except (TypeError, ValueError):
        w = {}
    if not isinstance(w, dict):
        w = {}
    nets = [n for n in w.get("networks") or [] if isinstance(n, dict) and isinstance(n.get("ssid"), str)]
    return {"country": str(w.get("country") or ""), "networks": nets}


def _wifi_json(w) -> str:
    return json.dumps({"country": w.get("country", ""), "networks": w.get("networks", [])}, sort_keys=True)


def _printable(s) -> bool:
    return all(32 <= ord(c) < 127 for c in s)


def wifi_network_values(d, old=None) -> dict:
    """A Wi-Fi network from the form. An empty password keeps old's."""
    ssid = d.get("ssid")
    ssid = ssid if isinstance(ssid, str) else ""
    security = str(d.get("security") or "psk")
    password = d.get("password")
    password = password if isinstance(password, str) else ""
    if not ssid or len(ssid.encode()) > 32:
        raise ValueError(_("the network name is 1 to 32 characters long"))
    if any(ord(c) < 32 or ord(c) == 127 for c in ssid):
        raise ValueError(_("the network name can't hold control characters"))
    if security not in WIFI_SECURITY:
        raise ValueError(_("unknown kind of Wi-Fi security"))
    if security == "none":
        password = ""
    else:
        if not password and old and old.get("security") != "none":
            password = old.get("password", "")
            if not password and old.get("saved"):
                # NetworkManager has it, and keeps it
                return {"ssid": ssid, "security": security, "password": "", "hidden": bool(svc.flag(d.get("hidden")))}
        if HEX_PSK_RE.match(password) and security == "psk":
            pass
        elif not (8 <= len(password) <= 63 and _printable(password)):
            raise ValueError(_("the Wi-Fi password is 8 to 63 letters, numbers and symbols (no accented letters)"))
    return {"ssid": ssid, "security": security, "password": password, "hidden": bool(svc.flag(d.get("hidden")))}


def _public_wifi(row) -> dict:
    """A row's Wi-Fi settings for the page: never the passwords."""
    w = _wifi(row)
    return {"country": w["country"],
            "networks": [{"ssid": n["ssid"], "security": n.get("security", "psk"), "hidden": bool(n.get("hidden")),
                          "has_password": bool(n.get("password") or n.get("saved"))} for n in w["networks"]]}


def _access_points(w, mask=False) -> dict:
    aps = {}
    for n in w["networks"]:
        sec = n.get("security") if n.get("security") in WIFI_SECURITY else "psk"
        auth = {"key-management": sec}
        if sec != "none":
            auth["password"] = PASSWORD_MASK if mask else n.get("password", "")
        aps[n["ssid"]] = {"auth": auth, **({"hidden": True} if n.get("hidden") else {})}
    return aps


def _unescape_iw(s) -> str:
    """iw prints an SSID's unprintable bytes (and spaces at its ends) as \\xNN."""
    raw = re.sub(rb"\\x([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), s.encode("utf-8", "surrogateescape"))
    return raw.decode("utf-8", "replace")


def parse_scan(text) -> list:
    """iw dev CARD scan's output: one entry per network name, the strongest
    access point's signal, sorted by signal."""
    found = {}
    for block in re.split(r"^BSS ", text, flags=re.M)[1:]:
        m = re.search(r"^\s*SSID: ?(.*)$", block, re.M)
        ssid = _unescape_iw(m.group(1)) if m else ""
        if not ssid or not ssid.strip("\x00"):
            continue
        sig = re.search(r"^\s*signal: (-?[\d.]+) dBm", block, re.M)
        freq = re.search(r"^\s*freq: ([\d.]+)", block, re.M)
        rsn = re.search(r"^\s*RSN:.*?(?=^\s\S|\Z)", block, re.M | re.S)
        suites = re.findall(r"Authentication suites: (.*)", rsn.group(0) if rsn else "")
        suites = " ".join(suites).split()
        if "PSK" in suites or (not rsn and re.search(r"^\s*WPA:", block, re.M)):
            security = "psk"
        elif "SAE" in suites:
            security = "sae"
        elif rsn:
            security = "enterprise"
        elif re.search(r"^\s*capability:.*\bPrivacy\b", block, re.M):
            security = "wep"
        else:
            security = "none"
        entry = {"ssid": ssid, "signal": round(float(sig.group(1))) if sig else None,
                 "freq": round(float(freq.group(1))) if freq else None, "security": security,
                 "connected": "-- associated" in block.split("\n", 1)[0]}
        have = found.get(ssid)
        if not have or (entry["signal"] or -999) > (have["signal"] or -999):
            entry["connected"] = entry["connected"] or bool(have and have["connected"])
            found[ssid] = entry
        elif entry["connected"]:
            have["connected"] = True
    return sorted(found.values(), key=lambda e: -(e["signal"] if e["signal"] is not None else -999))


def wifi_link(card) -> dict | None:
    """The network a Wi-Fi card is connected to now, or None."""
    if not shutil.which("iw"):
        return None
    rc, out, _x = _run("iw", "dev", card, "link")
    if rc or not out.startswith("Connected"):
        return None
    get = lambda key: (re.search(rf"^\s*{key}: ?(.*)$", out, re.M) or [None, ""])[1].strip()
    sig, freq = get("signal"), get("freq")
    return {"ssid": _unescape_iw(get("SSID")),
            "signal": round(float(sig.split()[0])) if re.match(r"^-?[\d.]+", sig) else None,
            "freq": round(float(freq)) if re.match(r"^[\d.]+$", freq) else None,
            "bitrate": get("tx bitrate").split(" MBit/s")[0]}


def wifi_scan(card) -> tuple:
    """(networks, error) for what the card can see. It's brought up first,
    as a card that's down can't scan."""
    if not shutil.which("iw"):
        return [], _("install Wi-Fi on the Features page first")
    _run("ip", "link", "set", card, "up")
    for attempt in range(4):
        rc, out, err = _run("iw", "dev", card, "scan", timeout=30)
        if rc == 0:
            return parse_scan(out), ""
        if "busy" not in err.lower() or attempt == 3:
            return [], (err or out).strip() or _("scanning failed")
        time.sleep(1.5)
    return [], _("scanning failed")


# --- Wi-Fi: importing what's set up now ---

def _wpa_conf_networks(path) -> list:
    """The networks in a wpa_supplicant.conf (ifupdown's wpa-conf, wpa_supplicant@CARD)."""
    try:
        with open(path) as f:
            text = f.read()
    except OSError:
        return []
    out = []
    for body in re.findall(r"^\s*network\s*=\s*\{(.*?)^\s*\}", text, re.M | re.S):
        kv = {}
        for line in body.splitlines():
            m = re.match(r"^\s*(\w+)=(.*)$", line)
            if m:
                kv[m.group(1)] = m.group(2).strip()
        if "wep_key0" in kv or "identity" in kv:
            continue
        psk = _conf_string(kv.get("psk", ""))
        n = _wifi_entry(_conf_string(kv.get("ssid", "")), psk, kv.get("key_mgmt") or ("WPA-PSK" if psk else "NONE"),
                        kv.get("scan_ssid") == "1")
        if n:
            out.append(n)
    return out


def _conf_string(v) -> str:
    """A wpa_supplicant value: "text", P"printf-escaped", or hex."""
    if v.startswith('P"') and v.endswith('"'):
        return bytes(v[2:-1], "utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
    if v.startswith('"') and v.endswith('"') and len(v) > 1:
        return v[1:-1]
    if HEX_PSK_RE.match(v):
        return v
    if re.match(r"^([0-9A-Fa-f]{2})+$", v):
        try:
            return bytes.fromhex(v).decode("utf-8")
        except ValueError:
            return ""
    return v


def _wifi_entry(ssid, password, key_mgmt, hidden) -> dict | None:
    """A network as stored, from another program's settings; None for kinds
    ThothNAS doesn't set up (WPA Enterprise, WEP, OWE)."""
    km = key_mgmt.upper().replace("-", "_")
    if "PSK" in km:
        security = "psk"
    elif "SAE" in km:
        security = "sae"
    elif any(x in km for x in ("EAP", "8021X", "802.1X", "WEP", "OWE")):
        return None
    else:
        security = "psk" if password else "none"
    try:
        return wifi_network_values({"ssid": ssid, "security": security, "password": password, "hidden": hidden})
    except ValueError:
        return None


def _ifupdown_wifi(paths=None) -> dict:
    """Wi-Fi networks ifupdown connects: wpa-ssid/wpa-psk lines (as the Debian
    installer writes them) or a wpa-conf file, by card."""
    found = {}
    for path in paths or ["/etc/network/interfaces"] + glob.glob("/etc/network/interfaces.d/*"):
        try:
            with open(path) as f:
                text = f.read()
        except OSError:
            continue
        card = None
        stanza = {}
        for line in text.splitlines() + ["iface -"]:
            words = line.split(None, 1)
            if words and words[0] in ("iface", "auto", "allow-hotplug", "mapping", "source"):
                if card and "wpa-wep-key0" not in stanza and (stanza.get("wpa-ssid") or stanza.get("wpa-conf")):
                    if stanza.get("wpa-conf"):
                        found.setdefault(card, []).extend(_wpa_conf_networks(stanza["wpa-conf"]))
                    else:
                        ssid = stanza["wpa-ssid"]
                        ssid = ssid[1:-1] if len(ssid) > 1 and ssid[0] == ssid[-1] == '"' else ssid
                        psk = stanza.get("wpa-psk", "")
                        psk = psk[1:-1] if len(psk) > 1 and psk[0] == psk[-1] == '"' else psk
                        n = _wifi_entry(ssid, psk, stanza.get("wpa-key-mgmt", ""), stanza.get("wpa-scan-ssid") == "1")
                        if n:
                            found.setdefault(card, []).append(n)
                card, stanza = (line.split()[1] if words[0] == "iface" and len(line.split()) > 1 else None), {}
            elif card and len(words) == 2 and words[0].startswith("wpa-"):
                stanza[words[0]] = words[1].strip()
    return found


def _netplan_wifi(paths=None) -> dict:
    """Wi-Fi networks in the netplan files, by card: {card: (country, networks)}."""
    found = {}
    for path in paths or sorted(glob.glob("/etc/netplan/*.yaml") + glob.glob("/etc/netplan/*.yml")):
        try:
            with open(path) as f:
                wifis = ((yaml.safe_load(f) or {}).get("network") or {}).get("wifis") or {}
        except (OSError, yaml.YAMLError, AttributeError):
            continue
        for card, c in wifis.items():
            c = c if isinstance(c, dict) else {}
            nets = []
            for ssid, ap in (c.get("access-points") or {}).items():
                ap = ap if isinstance(ap, dict) else {}
                auth = ap.get("auth") if isinstance(ap.get("auth"), dict) else {}
                password = str(auth.get("password") or ap.get("password") or "")
                km = str(auth.get("key-management") or ("psk" if password else "none"))
                n = _wifi_entry(str(ssid), password, km, ap.get("hidden"))
                if n:
                    nets.append(n)
            country, old = found.get(card, ("", []))
            found[card] = (str(c.get("regulatory-domain") or country), old + nets)
    return found


def _nm_wifi(paths=None) -> list:
    """NetworkManager's Wi-Fi connections: [(card or "", network)]."""
    out = []
    for path in paths or sorted(glob.glob("/etc/NetworkManager/system-connections/*")):
        cp = configparser.RawConfigParser(strict=False, interpolation=None)
        try:
            cp.read(path)
        except (configparser.Error, OSError, UnicodeDecodeError):
            continue
        if cp.get("connection", "type", fallback="") not in ("wifi", "802-11-wireless"):
            continue
        if any(cp.has_option(s, "wep-key0") for s in cp.sections()):
            continue
        sec = "wifi-security" if cp.has_section("wifi-security") else "802-11-wireless-security"
        n = _wifi_entry(cp.get("wifi", "ssid", fallback=""), cp.get(sec, "psk", fallback=""),
                        cp.get(sec, "key-mgmt", fallback="none"),
                        cp.get("wifi", "hidden", fallback="false").lower() == "true")
        if n:
            out.append((cp.get("connection", "interface-name", fallback=""), n))
    return out


def import_wifi(cards) -> dict:
    """{card: {"country", "networks"}} from netplan, ifupdown, wpa_supplicant@CARD
    and NetworkManager, so taking over keeps the NAS on its Wi-Fi."""
    plan = _netplan_wifi()
    ifup = _ifupdown_wifi()
    nm = _nm_wifi()
    out = {}
    for card in cards:
        country, nets = plan.get(card, ("", []))
        nets = nets + ifup.get(card, [])
        nets += _wpa_conf_networks(f"/etc/wpa_supplicant/wpa_supplicant-{card}.conf")
        nets += [n for c, n in nm if c in ("", card)]
        seen, unique = set(), []
        for n in nets:
            if n["ssid"] not in seen:
                seen.add(n["ssid"])
                unique.append(n)
        out[card] = {"country": country if COUNTRY_RE.match(country) else "", "networks": unique}
    return out


def manage_reason() -> str:
    """Why ThothNAS can't take over the network here, or ""."""
    if container():
        return _("ThothNAS is running in %(container)s, whose network belongs to the host", container=container_name())
    return _nm_only() or ("" if is_installed("netplan") else
                          _("install Network settings on the Features page first"))


def _ifupdown_names() -> list:
    """Interfaces ifupdown brings up, from /etc/network/interfaces and interfaces.d."""
    names = []
    for path in ["/etc/network/interfaces"] + glob.glob("/etc/network/interfaces.d/*"):
        try:
            with open(path) as f:
                names += [m.group(1) for m in re.finditer(r"^\s*iface\s+(\S+)\s+inet6?\s", f.read(), re.M)]
        except OSError:
            pass
    return sorted({n for n in names if n != "lo"})


def import_current() -> list:
    """Rows describing how the network is set up now: the physical NICs and the
    bridges, bonds and VLANs built on them (not Docker's or libvirt's)."""
    ifs = {i["name"]: i for i in interfaces()}
    gws = gateways()
    keep = {n for n, i in ifs.items() if i["physical"] and i["kind"] in ("Ethernet", "Wi-Fi")}
    while True:
        more = {n for n, i in ifs.items() if n not in keep and (
            (i["kind"] in ("Bridge", "Bond") and any(ifs[m]["master"] == n for m in keep))
            or (i["kind"] == "VLAN" and i["link"] in keep))}
        if not more:
            break
        keep |= more
    wifi = import_wifi([n for n in keep if ifs[n]["kind"] == "Wi-Fi"])
    # Named by the settings in use, as cloud images have it: ThothNAS's have to
    # go on doing that. netplan can't for Wi-Fi cards.
    given = netlosses.given_names({n for n in keep if ifs[n]["kind"] == "Ethernet"})
    rows = []
    for name in sorted(keep, key=lambda n: (["Ethernet", "Wi-Fi", "Bond", "VLAN", "Bridge"].index(ifs[n]["kind"]), n)):
        i = ifs[name]
        v4 = [a for a in i["addresses"] if a["family"] == "inet"]
        v6 = [a for a in i["addresses"] if a["family"] == "inet6"]
        row = {"name": name, "kind": {"Ethernet": "ethernet", "Wi-Fi": "wifi", "Bridge": "bridge", "Bond": "bond",
                                      "VLAN": "vlan"}[i["kind"]],
               "members": " ".join(sorted(m for m in keep if ifs[m]["master"] == name)),
               "vlan_id": i["vlan_id"], "vlan_link": i["link"] if i["kind"] == "VLAN" else "",
               "bond_mode": i["bond_mode"] if i["bond_mode"] in BOND_MODES else "active-backup",
               "stp": 1 if i["stp"] else 0, "mtu": i["mtu"] if i["mtu"] and i["mtu"] != 1500 else None, "wol": 0,
               "ipv4": "none", "addresses4": "", "gateway4": "", "ipv6": "auto", "addresses6": "", "gateway6": "",
               "wifi": _wifi_json(wifi[name]) if name in wifi else "", "uuid": "",
               "mac": netlosses.permanent_mac(name) if name in given else ""}
        if i["master"]:
            row["ipv6"] = "off"
        elif v4 and all(a["dynamic"] for a in v4):
            row["ipv4"] = "dhcp"
        elif v4:
            row["ipv4"] = "static"
            row["addresses4"] = " ".join(f"{a['address']}/{a['prefix']}" for a in v4 if not a["dynamic"])
            row["gateway4"] = next((g["gateway"] for g in gws if g["dev"] == name and "." in g["gateway"]), "")
        static6 = [a for a in v6 if not a["dynamic"]]
        if static6 and not i["master"]:
            row["ipv6"] = "static"
            row["addresses6"] = " ".join(f"{a['address']}/{a['prefix']}" for a in static6)
            row["gateway6"] = next((g["gateway"] for g in gws if g["dev"] == name and ":" in g["gateway"]), "")
        rows.append(row)
    return rows


# --- Interfaces: checking and netplan ---

def _rows() -> list:
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM network_ifaces ORDER BY name")]


def _applied_rows() -> list:
    try:
        return json.loads(svc.settings(PREFIX, {"applied": "[]"})["applied"] or "[]")
    except ValueError:
        return []


def _comparable(rows) -> list:
    return sorted(({k: (r.get(k) or "") if k in ("wifi", "uuid", "mac") else r.get(k) for k in IFACE_FIELDS} for r in rows),
                  key=lambda r: r["name"])


def _replace_rows(rows):
    with get_db() as conn:
        conn.execute("DELETE FROM network_ifaces")
        for r in rows:
            conn.execute(f"INSERT INTO network_ifaces ({', '.join(IFACE_FIELDS)}) VALUES "
                         f"({', '.join('?' for _f in IFACE_FIELDS)})", [r.get(k) for k in IFACE_FIELDS])


def _nm_base() -> list:
    """The rows as NetworkManager had them when editing started; [] when nothing is being edited."""
    try:
        return json.loads(svc.settings(PREFIX, {"nm_base": ""})["nm_base"] or "[]")
    except ValueError:
        return []


def stage_nm(edited=None):
    """Start editing NetworkManager's settings: from what they are now, or
    with rows edited already (tn-firstaid)."""
    now = nm.rows(interfaces())
    _replace_rows(now if edited is None else edited)
    svc.save_settings(PREFIX, {"nm_base": json.dumps(_comparable(now))})


def _problem(rows, base=()) -> str:
    """check_all(), but what was the matter before the edit (a second gateway,
    a card that's gone) doesn't stop changing something else."""
    problem = check_all(rows)
    return "" if problem and base and problem == check_all(base) else problem


def _addresses(text, version) -> list:
    out = []
    for a in _names(text):
        try:
            iface = ipaddress.ip_interface(a)
        except ValueError:
            raise ValueError(_("%(a)s is not an address with a prefix, such as %(example)s", a=a, example='192.168.1.10/24' if version == 4 else 'fd00::10/64'))
        if iface.version != version or "/" not in a:
            raise ValueError(_("%(a)s is not an IPv%(version)s address with a prefix", a=a, version=version))
        out.append(a)
    return out


def iface_values(d, iface_id=None) -> dict:
    """A row from the form, checked on its own; check_all() checks them together."""
    v = {k: str(d.get(k, "") or "").strip() for k in ("name", "kind", "vlan_link", "bond_mode", "ipv4",
                                                       "addresses4", "gateway4", "ipv6", "addresses6", "gateway6")}
    v["members"] = " ".join(_names(d.get("members")))
    v["stp"] = 1 if svc.flag(d.get("stp")) else 0
    v["wol"] = 1 if svc.flag(d.get("wol")) else 0
    v["kind"] = v["kind"] or "ethernet"
    v["ipv4"], v["ipv6"] = v["ipv4"] or "dhcp", v["ipv6"] or "auto"
    v["bond_mode"] = v["bond_mode"] or "active-backup"
    try:
        v["mtu"] = int(d["mtu"]) if str(d.get("mtu") or "").strip() else None
        v["vlan_id"] = int(d["vlan_id"]) if str(d.get("vlan_id") or "").strip() else None
    except (TypeError, ValueError):
        raise ValueError(_("MTU and VLAN ID are numbers"))
    if v["kind"] not in IFACE_KINDS or v["ipv4"] not in IPV4_MODES or v["ipv6"] not in IPV6_MODES:
        raise ValueError(_("unknown kind of interface or address setting"))
    if not IFNAME_RE.match(v["name"]):
        raise ValueError(_("name: up to 15 letters, numbers, dots, dashes and underscores, starting with a letter"))
    physical = {i["name"] for i in interfaces() if i["physical"]}
    if v["kind"] == "ethernet" and v["name"] not in physical:
        raise ValueError(_("%(name)s isn't a network card in this machine", name=v['name']))
    if v["kind"] == "ethernet" and v["name"] in wifi_cards():
        raise ValueError(_("%(name)s is a Wi-Fi card", name=v['name']))
    if v["kind"] == "wifi" and v["name"] not in wifi_cards():
        raise ValueError(_("%(name)s isn't a Wi-Fi card in this machine", name=v['name']))
    if v["kind"] not in ("ethernet", "wifi") and v["name"] in physical:
        raise ValueError(_("%(name)s is the name of a network card", name=v['name']))
    if v["kind"] == "vlan" and (not v["vlan_id"] or not 1 <= v["vlan_id"] <= 4094 or not v["vlan_link"]):
        raise ValueError(_("a VLAN needs an ID from 1 to 4094 and the interface it runs on"))
    if v["kind"] == "bond" and v["bond_mode"] not in BOND_MODES:
        raise ValueError(_("unknown bond mode"))
    if v["kind"] == "bond" and not _names(v["members"]):
        raise ValueError(_("a bond needs at least one network card"))
    if v["kind"] != "ethernet":
        v["wol"] = 0
    if v["mtu"] is not None and not 576 <= v["mtu"] <= 9216:
        raise ValueError(_("MTU: 576 to 9216"))
    v["addresses4"] = " ".join(_addresses(v["addresses4"], 4)) if v["ipv4"] == "static" else ""
    v["addresses6"] = " ".join(_addresses(v["addresses6"], 6)) if v["ipv6"] == "static" else ""
    if v["ipv4"] == "static" and not v["addresses4"]:
        raise ValueError(_("a fixed IPv4 setting needs an address, such as 192.168.1.10/24"))
    if v["ipv6"] == "static" and not v["addresses6"]:
        raise ValueError(_("a fixed IPv6 setting needs an address, such as fd00::10/64"))
    for key, version, mode in (("gateway4", 4, "ipv4"), ("gateway6", 6, "ipv6")):
        if v[mode] != "static":
            v[key] = ""
        elif v[key]:
            try:
                if ipaddress.ip_address(v[key]).version != version:
                    raise ValueError
            except ValueError:
                raise ValueError(_("the IPv%(version)s gateway is not an IPv%(version)s address", version=version))
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM network_ifaces WHERE name = ? AND id != ?", (v["name"], iface_id or 0)).fetchone():
            raise ValueError(_("%(name)s is already set up", name=v['name']))
    return v


def check_all(rows) -> str:
    """What's wrong with the interfaces taken together, or ""."""
    names = {r["name"]: r for r in rows}
    parent = {}
    for r in rows:
        for m in _names(r["members"]):
            if m not in names:
                return _("%(name)s includes %(m)s, which isn't set up", name=r['name'], m=m)
            if m in parent:
                return _("%(m)s is in both %(parent)s and %(name)s", m=m, parent=parent[m], name=r['name'])
            if r["kind"] == "bond" and names[m]["kind"] != "ethernet":
                return _("a bond is made of network cards; %(m)s isn't one", m=m)
            if r["kind"] == "bridge" and names[m]["kind"] == "bridge":
                return _("a bridge can't contain the bridge %(m)s", m=m)
            if names[m]["kind"] == "wifi":
                return _("%(m)s is a Wi-Fi card, which can't be in a bridge or bond", m=m)
            parent[m] = r["name"]
        if r["kind"] == "vlan" and (r["vlan_link"] not in names or r["vlan_link"] == r["name"]):
            return _("the VLAN %(name)s runs on %(vlan_link)s, which isn't set up", name=r['name'], vlan_link=r['vlan_link'])
        if r["kind"] == "vlan" and names[r["vlan_link"]]["kind"] == "wifi":
            return _("the VLAN %(name)s can't run on the Wi-Fi card %(vlan_link)s", name=r['name'], vlan_link=r['vlan_link'])
    # A Wi-Fi card without a network to join connects nothing
    on_net = [r for r in rows if r["name"] not in parent and (r["kind"] != "wifi" or _wifi(r)["networks"])
              and (r["ipv4"] != "none" or r["ipv6"] in ("dhcp", "static"))]
    if not on_net:
        return _("no interface would get an address, so nothing could reach this NAS")
    for key, family in (("gateway4", "IPv4"), ("gateway6", "IPv6")):
        if len([r for r in rows if r[key]]) > 1:
            return _("only one interface can have the %(family)s gateway", family=family)
    physical = {i["name"] for i in interfaces() if i["physical"]}
    missing = [r["name"] for r in rows if r["kind"] in ("ethernet", "wifi") and r["name"] not in physical]
    if missing:
        return _("%(names)s isn't in this machine any more", names=', '.join(missing))
    if any(r["kind"] == "wifi" and _wifi(r)["networks"] for r in rows) and not is_installed("wifi"):
        return _("install Wi-Fi on the Features page first, to connect to Wi-Fi networks")
    return ""


def netplan_config(rows, mask=False) -> dict:
    """The netplan settings; mask puts PASSWORD_MASK for Wi-Fi passwords, to show them."""
    members = {m for r in rows for m in _names(r["members"])}
    # Boot waits for these to be up; unplugged spare NICs shouldn't hold it up
    required = {r["name"] for r in rows if r["gateway4"] or r["gateway6"] or r["ipv4"] == "dhcp"}
    sections = {"ethernets": {}, "wifis": {}, "bonds": {}, "vlans": {}, "bridges": {}}
    for r in rows:
        c = {}
        if r["kind"] == "wifi":
            w = _wifi(r)
            if not w["networks"]:
                continue
            if w["country"]:
                c["regulatory-domain"] = w["country"]
            c["access-points"] = _access_points(w, mask)
        if r["kind"] == "ethernet" and r.get("mac"):
            c.update({"match": {"macaddress": r["mac"]}, "set-name": r["name"]})
        if r["kind"] in ("bridge", "bond"):
            c["interfaces"] = _names(r["members"])
        if r["kind"] == "bridge":
            c["parameters"] = {"stp": bool(r["stp"]), "forward-delay": 15 if r["stp"] else 0}
        if r["kind"] == "bond":
            c["parameters"] = {"mode": r["bond_mode"], "mii-monitor-interval": 100}
            if r["bond_mode"] == "802.3ad":
                c["parameters"].update({"lacp-rate": "fast", "transmit-hash-policy": "layer3+4"})
        if r["kind"] == "vlan":
            c.update({"id": int(r["vlan_id"]), "link": r["vlan_link"]})
        if r["name"] in members:
            # A member carries no addresses of its own
            c.update({"dhcp4": False, "dhcp6": False, "accept-ra": False, "link-local": []})
        else:
            c["dhcp4"] = r["ipv4"] == "dhcp"
            c["dhcp6"] = r["ipv6"] == "dhcp"
            c["accept-ra"] = r["ipv6"] in ("auto", "dhcp")
            if r["ipv6"] == "off":
                c["link-local"] = []
            addresses = _names(r["addresses4"]) + _names(r["addresses6"])
            if addresses:
                c["addresses"] = addresses
            routes = [{"to": "default", "via": r[k]} for k in ("gateway4", "gateway6") if r[k]]
            if routes:
                c["routes"] = routes
        if r["mtu"]:
            c["mtu"] = int(r["mtu"])
        if r["kind"] == "ethernet" and r["wol"]:
            c["wakeonlan"] = True
        if r["name"] not in required:
            c["optional"] = True
        sections[{"ethernet": "ethernets", "wifi": "wifis", "bond": "bonds", "vlan": "vlans",
                  "bridge": "bridges"}[r["kind"]]][r["name"]] = c
    return {"network": {"version": 2, "renderer": "networkd", **{k: v for k, v in sections.items() if v}}}


def netplan_text(rows, mask=False) -> str:
    return "# Written by ThothNAS - change it on the Network page\n" + \
        yaml.safe_dump(netplan_config(rows, mask), sort_keys=False, default_flow_style=False)


def _validate_netplan(text) -> str:
    """netplan's own check of the file, in a scratch root; "" when it's fine."""
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "etc", "netplan"))
        path = os.path.join(root, "etc", "netplan", os.path.basename(NETPLAN_FILE))
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o600)
        rc, out, err = _run("netplan", "generate", "--root-dir", root, timeout=60)
        return (err or out).strip() if rc else ""


def _fingerprint(config) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True, default=str).encode()).hexdigest()


def _hide_secrets(v):
    if isinstance(v, dict):
        return {k: PASSWORD_MASK if re.search(r"password|secret|^keys?$|psk", str(k)) else _hide_secrets(x)
                for k, x in v.items()}
    return [_hide_secrets(x) for x in v] if isinstance(v, list) else v


def edited_outside() -> dict | None:
    """What was changed in ThothNAS's netplan file by hand since it was
    written: {"missing", "diff"}, or None. The next apply would replace it.
    Comments don't count, and passwords aren't shown."""
    if not _managed():
        return None
    try:
        with open(NETPLAN_FILE) as f:
            config = yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {"missing": True, "diff": ""}
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return {"missing": False, "diff": _("The file can't be read as YAML.")}
    ours = netplan_config(_applied_rows())
    # "written" wasn't always kept, and an update may write the same settings
    # another way: either of the two matching means nobody edited it
    if config == ours or _fingerprint(config) == svc.settings(PREFIX, {"written": ""})["written"]:
        return None
    dump = lambda c: yaml.safe_dump(_hide_secrets(c), sort_keys=True, default_flow_style=False).splitlines()
    return {"missing": False, "diff": "\n".join(difflib.unified_diff(
        dump(ours), dump(config), "ThothNAS", NETPLAN_FILE, lineterm=""))}


def _other_netplan() -> list:
    """Netplan files next to ThothNAS's own, which netplan merges with it."""
    return sorted(f for f in glob.glob("/etc/netplan/*.yaml") + glob.glob("/etc/netplan/*.yml") if f != NETPLAN_FILE)


def losses(rows) -> list:
    """What taking over with these rows would lose (modules/netlosses.py)."""
    return netlosses.find(rows, wifi_link, NETPLAN_FILE)


# --- Interfaces: applying, with the safety rollback ---

def pending() -> dict | None:
    try:
        with open(PENDING) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _save_pending(p):
    os.makedirs(STATE_DIR, exist_ok=True)
    _write(PENDING, json.dumps(p))


def _rollback_now():
    _run("systemctl", "stop", f"{ROLLBACK_UNIT}.timer")
    _run("systemd-run", "--on-active=1", ON_TIME, os.path.join(BIN_DIR, "tn-network-rollback"))


def _snapshot(full) -> dict:
    """Save what a change replaces under BEFORE, for tn-network-rollback:
    the netplan files, and with full (taking over or handing back) everything
    else the network depends on: ifupdown's files, resolv.conf, cloud-init's
    network setting and whether networkd and resolved are on."""
    shutil.rmtree(BEFORE, ignore_errors=True)
    os.makedirs(os.path.join(BEFORE, "netplan"))
    for f in glob.glob("/etc/netplan/*.yaml") + glob.glob("/etc/netplan/*.yml"):
        shutil.copy2(f, os.path.join(BEFORE, "netplan"))
    p = {"full": full, "units": {}, "resolv": {}, "ifupdown": [], "cloud_cfg": False}
    if full:
        if os.path.exists("/etc/network/interfaces"):
            shutil.copy2("/etc/network/interfaces", BEFORE)
        if os.path.isdir("/etc/network/interfaces.d"):
            shutil.copytree("/etc/network/interfaces.d", os.path.join(BEFORE, "interfaces.d"))
        if os.path.islink("/etc/resolv.conf"):
            p["resolv"] = {"link": os.readlink("/etc/resolv.conf")}
        elif os.path.exists("/etc/resolv.conf"):
            shutil.copy2("/etc/resolv.conf", BEFORE)
            p["resolv"] = {"file": True}
        if os.path.exists(CLOUD_CFG):
            shutil.copy2(CLOUD_CFG, BEFORE)
            p["cloud_cfg"] = True
        for unit in ("systemd-networkd", "systemd-resolved") + NM_UNITS + _wpa_units():
            p["units"][unit] = _run("systemctl", "is-enabled", unit)[1].strip() or "missing"
        p["ifupdown"] = _ifupdown_names()
    return p


def _wpa_units() -> tuple:
    """wpa_supplicant run for one card by systemd (as on Raspberry Pi OS), which
    would fight netplan's own over the card."""
    return tuple(f"wpa_supplicant@{c}" for c in sorted(wifi_cards()))


def _keep_original(p):
    """At the first take-over, keep what it replaced for good, to hand back later."""
    if os.path.exists(ORIGINAL):
        return
    shutil.copytree(BEFORE, ORIGINAL)
    _write(os.path.join(ORIGINAL, "state.json"),
           json.dumps({k: p[k] for k in ("units", "resolv", "ifupdown", "cloud_cfg")}))


def _take_over(task, p):
    """Hand the network from ifupdown or other netplan files to ThothNAS's."""
    res = run_playbook("network/takeover.yml", on_output=task.write, timeout=600)
    if res.get("rc", 1):
        raise RuntimeError("installing systemd-resolved or starting systemd-networkd failed")
    # networkd and NetworkManager would both set up the same interfaces
    for unit in NM_UNITS + tuple(u for u in p["units"] if u.startswith("wpa_supplicant@")):
        if p["units"].get(unit) == "enabled" or svc.active(unit):
            rc, out, err = _run("systemctl", "disable", "--now", unit, timeout=120)
            task.write(f"{unit}: {'turned off' if rc == 0 else (err or out).strip()}\n")
    for name in p["ifupdown"]:
        rc, out, err = _run("ifdown", "--force", name, timeout=60)
        task.write(f"ifdown {name}: {'done' if rc == 0 else (err or out).strip()}\n")
    if p["ifupdown"]:
        _write("/etc/network/interfaces", "# ThothNAS sets up the network with netplan (/etc/netplan); the old\n"
                                          f"# file is kept in {ORIGINAL}\nauto lo\niface lo inet loopback\n"
                                          "source /etc/network/interfaces.d/*\n")
        for f in glob.glob("/etc/network/interfaces.d/*"):
            with open(f) as fh:
                if re.search(r"^\s*iface\s+(?!lo\s)", fh.read(), re.M):
                    os.remove(f)
    for f in glob.glob("/etc/netplan/*.yaml") + glob.glob("/etc/netplan/*.yml"):
        if f != NETPLAN_FILE:
            os.remove(f)
    # Cloud images would write their own network settings again at boot
    if os.path.isdir(os.path.dirname(CLOUD_CFG)) and not os.path.exists(CLOUD_CFG):
        _write(CLOUD_CFG, "# Written by ThothNAS, which sets up the network\nnetwork: {config: disabled}\n")


def _netplan_devices(paths) -> set:
    """Bridges, bonds and VLANs the given netplan files define."""
    names = set()
    for path in paths:
        try:
            with open(path) as f:
                net = (yaml.safe_load(f) or {}).get("network") or {}
        except (OSError, yaml.YAMLError):
            continue
        for section in ("bridges", "bonds", "vlans"):
            names |= set(net.get(section) or {})
    return names


def _stop_networkd():
    """Its sockets too, or the next thing that asks for it starts it again, and
    the wpa_supplicants netplan runs for it."""
    _run("systemctl", "stop", "systemd-networkd*.socket", "systemd-networkd.service", "netplan-wpa-*.service",
         timeout=60)


def _hand_back(task, info):
    """Put back the files and services ThothNAS replaced when it took over."""
    ours = {r["name"] for r in _applied_rows() if r["kind"] != "ethernet"}
    originals = glob.glob(os.path.join(ORIGINAL, "netplan", "*"))
    if os.path.exists(NETPLAN_FILE):
        os.remove(NETPLAN_FILE)
    for f in originals:
        shutil.copy2(f, "/etc/netplan/")
    if os.path.exists(os.path.join(ORIGINAL, "interfaces")):
        shutil.copy2(os.path.join(ORIGINAL, "interfaces"), "/etc/network/interfaces")
    for f in glob.glob(os.path.join(ORIGINAL, "interfaces.d", "*")):
        shutil.copy2(f, "/etc/network/interfaces.d/")
    if not info.get("cloud_cfg") and os.path.exists(CLOUD_CFG):
        os.remove(CLOUD_CFG)
    if (info.get("units") or {}).get("NetworkManager") == "enabled":
        # netplan told udev to keep NetworkManager off ThothNAS's cards, and
        # leaves that behind when its files no longer say so: NetworkManager
        # would ignore them until a restart. generate writes it again for
        # cards that are still networkd's.
        # networkd goes first: NetworkManager leaves a card alone that already
        # has addresses, and with its files gone, networkd uses DHCP on every
        # card on Ubuntu, with a file left in /run by the boot image. Off for
        # good first: while enabled, starting NetworkManager starts it too.
        cards = [os.path.basename(f)[len("10-netplan-"):-len(".network")] for f in glob.glob(NETWORKD_FILES)]
        if info["units"].get("systemd-networkd") != "enabled":
            _run("systemctl", "disable", "systemd-networkd")
        _stop_networkd()
        for name in ours - _netplan_devices(originals):
            _run("ip", "link", "del", name)
        for name in cards:
            _run("ip", "addr", "flush", "dev", name)
        if os.path.exists(NM_DENY_RULES):
            os.remove(NM_DENY_RULES)
        for cmd in (("netplan", "generate"), ("udevadm", "control", "--reload"),
                    ("udevadm", "trigger", "--action=change", "--subsystem-match=net"), ("udevadm", "settle")):
            _run(*cmd, timeout=60)
    # NetworkManager first, so it is there for the netplan files that name it
    for unit in NM_UNITS + tuple(u for u in info.get("units") or {} if u.startswith("wpa_supplicant@")):
        if (info.get("units") or {}).get(unit) == "enabled":
            _run("systemctl", "enable", "--now", unit, timeout=120)
    if (info.get("units") or {}).get("systemd-networkd") == "enabled":
        _run("systemctl", "enable", "--now", "systemd-networkd", timeout=120)
    resolv = info.get("resolv") or {}
    if resolv.get("link") or resolv.get("file"):
        os.remove("/etc/resolv.conf") if os.path.lexists("/etc/resolv.conf") else None
        if resolv.get("link"):
            os.symlink(resolv["link"], "/etc/resolv.conf")
        else:
            shutil.copy2(os.path.join(ORIGINAL, "resolv.conf"), "/etc/resolv.conf")
    if originals:
        rc, out, err = _run("netplan", "apply", timeout=120)
        if rc:
            raise RuntimeError(f"netplan apply failed: {(err or out).strip()}")
    # ThothNAS's bridges, bonds and VLANs that the old settings don't have
    for name in ours - _netplan_devices(glob.glob("/etc/netplan/*.yaml")):
        _run("ip", "link", "del", name)
    for unit, state in (info.get("units") or {}).items():
        if state != "enabled" and unit not in NM_UNITS:
            if unit == "systemd-networkd":
                _stop_networkd()
            _run("systemctl", "disable", "--now", unit)
    if info.get("ifupdown"):
        # networkd leaves its addresses behind when it stops
        for name in info["ifupdown"]:
            _run("ip", "addr", "flush", "dev", name)
        rc, out, err = _run("systemctl", "restart", "networking", timeout=120)
        task.write(f"ifupdown: {'started' if rc == 0 else (err or out).strip()}\n")


def _start_change(write, p, seconds, by) -> bool:
    """Record the change as waiting and schedule its rollback, before
    anything changes, so the rollback runs whatever happens next."""
    p.update({"created": time.time(), "deadline": time.time() + seconds, "seconds": seconds,
              "applied": False, "by": by})
    _save_pending(p)
    _run("systemctl", "reset-failed", f"{ROLLBACK_UNIT}.timer", f"{ROLLBACK_UNIT}.service")
    rc, out, err = _run("systemd-run", f"--unit={ROLLBACK_UNIT}", f"--on-active={seconds}", ON_TIME,
                        "--timer-property=AccuracySec=1s", os.path.join(BIN_DIR, "tn-network-rollback"))
    if rc:
        os.remove(PENDING)
        write(f"Could not schedule the safety rollback, so nothing was changed: {(err or out).strip()}\n")
    return rc == 0


def _finish_change(write, p) -> int:
    p["applied"] = True
    _save_pending(p)
    write(f"Done. Keep this on the Network page within {p['seconds'] // 60} minutes, or it's undone.\n")
    return 0


def _new_devices(rows) -> list:
    return [r["name"] for r in rows if r["kind"] not in ("ethernet", "wifi")
            and not os.path.exists(f"/sys/class/net/{r['name']}")]


def nm_plan(rows, base, found=None) -> dict:
    # A fixed address no longer learns DNS servers by DHCP, so it keeps those of now
    dns = [] if svc.settings(PREFIX, DEFAULTS)["dns"] else list(dict.fromkeys(
        x["server"] for x in dns_in_use()["servers"] if "." in x["server"] and not x["server"].startswith("127.")))
    return nm.plan(base, rows, nm.profiles() if found is None else found, dns)


def apply_nm(task, by="") -> int:
    """Carry the staged edits over to NetworkManager's profiles."""
    write = task.write
    rows, base = _comparable(_rows()), _nm_base()
    problem = _problem(rows, base) if base else "nothing was changed"
    if problem:
        write(f"Not applied: {problem}.\n")
        return 1
    if pending():
        write("A previous change is still waiting to be kept or undone.\n")
        return 1
    found = nm.profiles()
    clash = nm.conflicts(base, rows, _comparable(nm.rows(interfaces(), found)))
    if clash:
        write(f"Not applied: {', '.join(clash)} changed in NetworkManager since you started editing. "
              "Discard the changes here and make them again.\n")
        return 1
    plan = nm_plan(rows, base, found)
    if not plan["steps"]:
        write("Nothing to change.\n")
        return 1
    p = _snapshot(False)
    try:
        nm.persist(plan, found)
        p["nm"] = nm.snapshot(os.path.join(BEFORE, "nm"), plan, found)
    except (RuntimeError, OSError) as e:
        write(f"Not applied: {e}\n")
        return 1
    p["new_devices"] = _new_devices(rows)
    if not _start_change(write, p, ROLLBACK_SECONDS, by):
        return 1
    try:
        nm.apply(plan, write)
        nm.bring_up(plan, interfaces(), write)
        apply_dns(write)
    except Exception as e:
        write(f"{e}\nPutting the previous settings back now.\n")
        _rollback_now()
        return 1
    return _finish_change(write, p)


def apply_interfaces(task, takeover, by="") -> int:
    if backend() == "nm" and not takeover:
        return apply_nm(task, by)
    write = task.write
    rows = _rows()
    problem = check_all(rows)
    if problem:
        write(f"Not applied: {problem}.\n")
        return 1
    text = netplan_text(rows)
    problem = _validate_netplan(text)
    if problem:
        write(f"netplan refused the settings, nothing was changed:\n{problem}\n")
        return 1
    if pending():
        write("A previous change is still waiting to be kept or undone.\n")
        return 1
    p = _snapshot(takeover)
    if takeover:
        _keep_original(p)
    p["new_devices"] = _new_devices(rows)
    p["written"] = _fingerprint(yaml.safe_load(text))
    if not takeover and os.path.exists(NETPLAN_FILE) and edited_outside():
        shutil.copy2(NETPLAN_FILE, EDITED)
        write(f"{NETPLAN_FILE} was changed by hand; that version is kept in {EDITED}\n")
    if not _start_change(write, p, TAKEOVER_SECONDS if takeover else ROLLBACK_SECONDS, by):
        return 1
    try:
        if takeover:
            _take_over(task, p)
        _write(NETPLAN_FILE, text)
        os.chmod(NETPLAN_FILE, 0o600)
        write("Applying the network settings...\n")
        rc, out, err = _run("netplan", "apply", timeout=120)
        if rc:
            raise RuntimeError(f"netplan apply failed: {(err or out).strip()}")
        # Bridges, bonds and VLANs taken out of the settings, which netplan leaves behind
        gone = {r["name"] for r in _applied_rows() if r["kind"] != "ethernet"} - {r["name"] for r in rows}
        for name in gone:
            _run("ip", "link", "del", name)
        apply_dns(write)
    except Exception as e:
        write(f"{e}\nPutting the previous settings back now.\n")
        _rollback_now()
        return 1
    return _finish_change(write, p)


def hand_back(task, by="") -> int:
    """Stop managing the network: the files and services from before ThothNAS
    took over come back, with the same keep-or-undo safety net."""
    write = task.write
    try:
        with open(os.path.join(ORIGINAL, "state.json")) as f:
            info = json.load(f)
    except (OSError, ValueError):
        write(f"The settings from before ThothNAS took over aren't in {ORIGINAL}, so there's nothing to hand back to.\n")
        return 1
    if pending():
        write("A previous change is still waiting to be kept or undone.\n")
        return 1
    p = _snapshot(True)
    p.update({"hand_back": True, "new_devices": []})
    if not _start_change(write, p, TAKEOVER_SECONDS, by):
        return 1
    try:
        write("Putting back the network settings from before ThothNAS took over...\n")
        _hand_back(task, info)
    except Exception as e:
        write(f"{e}\nPutting ThothNAS's settings back now.\n")
        _rollback_now()
        return 1
    return _finish_change(write, p)


def confirm():
    p = pending()
    os.remove(PENDING)
    shutil.rmtree(BEFORE, ignore_errors=True)
    _run("systemctl", "stop", f"{ROLLBACK_UNIT}.timer")
    if "nm" in p:
        _replace_rows([])
        svc.save_settings(PREFIX, {"nm_base": ""})
    elif p.get("hand_back"):
        _replace_rows([])
        svc.save_settings(PREFIX, {"managed": False, "applied": "[]", "written": ""})
    else:
        svc.save_settings(PREFIX, {"managed": True, "applied": json.dumps(_comparable(_rows())),
                                   "written": p.get("written", "")})
    return p


# --- Routes ---

@network_bp.route("/")
@login_required
def index():
    return render_template("network/index.html")


def _manage_state() -> dict:
    """The interface settings as the page edits them."""
    back, rows, waiting = backend(), _rows(), pending()
    base, kept, problem = [], {}, ""
    if back == "nm":
        base, now = _nm_base(), nm.rows(interfaces())
        kept = {r["name"]: r["kept"] for r in now}
        # Shown as they are until something is edited
        rows = rows if base else now
        problem, dirty = _problem(rows, base) if base else "", bool(base) and _comparable(rows) != base
    else:
        problem, dirty = check_all(rows) if rows else "", _comparable(rows) != _comparable(_applied_rows())
    return {"managed": back == "netplan", "backend": back, "staged": bool(base),
            "reason": "" if back else manage_reason(),
            "rows": [{**r, "wifi": _public_wifi(r), "kept": kept.get(r["name"], [])} for r in rows],
            "problem": problem, "dirty": dirty, "pending": waiting, "now": time.time(), "bond_modes": BOND_MODES,
            "losses": losses(rows) if rows and not back and not waiting else [],
            "edited": None if waiting else edited_outside(),
            "others": _other_netplan() if back == "netplan" else []}


@network_bp.route("/api/state")
@login_required
def state():
    manage = _manage_state()
    return jsonify({"interfaces": interfaces(), "gateways": gateways(), "dns": dns_in_use(),
                    "manager": "ThothNAS (netplan, with systemd-networkd)" if manage["managed"]
                    else "NetworkManager" if manage["backend"] == "nm" else manager(),
                    "host": host(), "time": time_state(),
                    "settings": svc.settings(PREFIX, DEFAULTS), "resolved": _resolved(),
                    "dns_editable": _resolved() or _nm_dns(),
                    "container": container_name(), "manage": manage})


@network_bp.route("/api/timezones")
@login_required
def list_timezones():
    return jsonify(timezones())


@network_bp.route("/api/host", methods=["PUT"])
@login_required
def put_host():
    d = request.get_json(silent=True) or {}
    name = str(d.get("hostname", "")).strip().lower()
    domain = str(d.get("domain", "")).strip().lower().strip(".")
    if not HOSTNAME_RE.match(name):
        return jsonify({"error": _("host name: up to 63 letters, numbers and dashes, not starting or ending with a dash")}), 400
    if domain and (not all(LABEL_RE.match(p) for p in domain.split(".")) or len(name) + len(domain) > 252):
        return jsonify({"error": _("domain: names of letters, numbers and dashes separated by dots, such as home.arpa")}), 400
    err = set_host(name, domain)
    return (jsonify({"error": err}), 500) if err else jsonify({"ok": True})


@network_bp.route("/api/hosts")
@login_required
def list_hosts():
    return jsonify({"rows": _host_rows(), "others": hosts_others(), "overwritten": hosts_overwritten()})


@network_bp.route("/api/hosts", methods=["POST"])
@network_bp.route("/api/hosts/<int:host_id>", methods=["PUT"])
@login_required
def save_host_entry(host_id=None):
    v = host_values(request.get_json(silent=True) or {}, host_id)
    if isinstance(v, str):
        return jsonify({"error": v}), 400
    with get_db() as db:
        if host_id is None:
            db.execute("INSERT INTO network_hosts (address, names, comment) VALUES (?, ?, ?)",
                       (v["address"], v["names"], v["comment"]))
        elif not db.execute("UPDATE network_hosts SET address = ?, names = ?, comment = ? WHERE id = ?",
                            (v["address"], v["names"], v["comment"], host_id)).rowcount:
            return jsonify({"error": _("entry not found")}), 404
    out = []
    return (jsonify({"error": "".join(out).strip()}), 500) if apply_hosts(out.append) else jsonify({"ok": True})


@network_bp.route("/api/hosts/<int:host_id>", methods=["DELETE"])
@login_required
def delete_host_entry(host_id):
    with get_db() as db:
        if not db.execute("DELETE FROM network_hosts WHERE id = ?", (host_id,)).rowcount:
            return jsonify({"error": _("entry not found")}), 404
    out = []
    return (jsonify({"error": "".join(out).strip()}), 500) if apply_hosts(out.append) else jsonify({"ok": True})


@network_bp.route("/api/dns", methods=["PUT"])
@login_required
def put_dns():
    d = request.get_json(silent=True) or {}
    if not _resolved() and not _nm_dns():
        return jsonify({"error": _("DNS servers here are set by %(manager)s, not systemd-resolved, so ThothNAS can't change them yet", manager=manager())}), 409
    servers, search = _names(d.get("servers")), _names(str(d.get("search", "")).lower())
    for s in servers:
        try:
            ipaddress.ip_address(s)
        except ValueError:
            return jsonify({"error": _("%(address)s is not an IP address", address=s)}), 400
    if len(servers) > 8 or any(not all(LABEL_RE.match(p) for p in dom.strip(".").split(".")) for dom in search):
        return jsonify({"error": _("up to 8 servers, and search domains such as home.arpa")}), 400
    svc.save_settings(PREFIX, {"dns": " ".join(servers), "search": " ".join(d.strip(".") for d in search)})
    out = []
    rc = apply_dns(out.append)
    return (jsonify({"error": "".join(out).strip() or "systemd-resolved didn't restart"}), 500) if rc else jsonify({"ok": True})


@network_bp.route("/api/time", methods=["PUT"])
@login_required
def put_time():
    d = request.get_json(silent=True) or {}
    tz = str(d.get("timezone", "")).strip()
    if tz and tz != time_state()["timezone"]:
        if tz not in timezones():
            return jsonify({"error": _("unknown time zone %(tz)s", tz=tz)}), 400
        rc, _x, err = _run("timedatectl", "set-timezone", tz)
        if rc:
            return jsonify({"error": err.strip()}), 500
    servers = _names(d.get("servers")) if "servers" in d else None
    serve = svc.flag(d["serve"]) if "serve" in d else None
    if servers and (len(servers) > 8 or any(not re.match(r"^[A-Za-z0-9][A-Za-z0-9.:-]*$", s) for s in servers)):
        return jsonify({"error": _("time servers: up to 8 host names or addresses")}), 400
    if (servers or serve) and not is_installed("chrony"):
        return jsonify({"error": _("install time sync (chrony) first")}), 409
    if servers is not None:
        svc.save_settings(PREFIX, {"ntp": " ".join(servers)})
    if serve is not None:
        svc.save_settings(SERVE_PREFIX, {"enabled": "1" if serve else "0"})
    if servers is not None or serve is not None:
        out = []
        if apply_ntp(out.append):
            return jsonify({"error": "".join(out).strip() or "chrony didn't restart"}), 500
    if "sync" in d and not container():
        rc, _x, err = _run("timedatectl", "set-ntp", "true" if svc.flag(d["sync"]) else "false")
        if rc:
            return jsonify({"error": err.strip()}), 500
    return jsonify({"ok": True})


# --- Interface routes ---

def _editable():
    """An error reply when interfaces can't be edited right now, or None."""
    if pending():
        return jsonify({"error": _("a change is waiting to be kept or undone first")}), 409
    reason = "" if backend() else manage_reason()
    return (jsonify({"error": reason}), 409) if reason else None


def _start_edit():
    """_editable(), and with NetworkManager the current settings staged to
    edit when nothing is being edited yet."""
    err = _editable()
    if not err and backend() == "nm" and not _nm_base():
        stage_nm()
    return err


@network_bp.route("/api/ifaces/import", methods=["POST"])
@login_required
def import_ifaces():
    """Start from the current setup (before taking over, or to start again)."""
    err = _editable()
    if err:
        return err
    if backend() == "nm":
        stage_nm()
        return jsonify({"ok": True, "rows": len(_nm_base())})
    rows = import_current()
    _replace_rows(rows)
    # With fixed addresses, the DNS servers came from the old settings, not DHCP
    s = svc.settings(PREFIX, DEFAULTS)
    if any(r["ipv4"] == "static" for r in rows) and not s["dns"]:
        servers = [x["server"] for x in dns_in_use()["servers"] if not x["server"].startswith("127.")]
        if servers:
            svc.save_settings(PREFIX, {"dns": " ".join(dict.fromkeys(servers))})
    return jsonify({"ok": True, "rows": len(rows)})


@network_bp.route("/api/ifaces", methods=["POST"])
@network_bp.route("/api/ifaces/<int:iface_id>", methods=["PUT"])
@login_required
def save_iface(iface_id=None):
    err = _start_edit()
    if err:
        return err
    try:
        v = iface_values(request.get_json(silent=True) or {}, iface_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        if iface_id:
            old = conn.execute("SELECT name FROM network_ifaces WHERE id = ?", (iface_id,)).fetchone()
            if not old:
                return jsonify({"error": _("no such interface")}), 404
            conn.execute(f"UPDATE network_ifaces SET {', '.join(k + ' = ?' for k in EDIT_FIELDS)} WHERE id = ?",
                         [v[k] for k in EDIT_FIELDS] + [iface_id])
            if old["name"] != v["name"]:
                # Keep what refers to it by name
                for r in conn.execute("SELECT id, members, vlan_link FROM network_ifaces").fetchall():
                    members = " ".join(v["name"] if m == old["name"] else m for m in _names(r["members"]))
                    link = v["name"] if r["vlan_link"] == old["name"] else r["vlan_link"]
                    conn.execute("UPDATE network_ifaces SET members = ?, vlan_link = ? WHERE id = ?",
                                 (members, link, r["id"]))
        else:
            conn.execute(f"INSERT INTO network_ifaces ({', '.join(EDIT_FIELDS)}) VALUES "
                         f"({', '.join('?' for _f in EDIT_FIELDS)})", [v[k] for k in EDIT_FIELDS])
    return jsonify({"ok": True})


@network_bp.route("/api/ifaces/<int:iface_id>", methods=["DELETE"])
@login_required
def delete_iface(iface_id):
    err = _start_edit()
    if err:
        return err
    with get_db() as conn:
        row = conn.execute("SELECT name FROM network_ifaces WHERE id = ?", (iface_id,)).fetchone()
        if not row:
            return jsonify({"error": _("no such interface")}), 404
        users = [r["name"] for r in conn.execute("SELECT name, members, vlan_link FROM network_ifaces")
                 if row["name"] in _names(r["members"]) or r["vlan_link"] == row["name"]]
        if users:
            return jsonify({"error": _("%(name)s is used by %(users)s; change that first", name=row['name'], users=', '.join(users))}), 409
        conn.execute("DELETE FROM network_ifaces WHERE id = ?", (iface_id,))
    return jsonify({"ok": True})


@network_bp.route("/api/ifaces/preview")
@login_required
def preview_ifaces():
    rows = _rows()
    if backend() == "nm":
        base = _nm_base()
        return jsonify({"commands": nm.describe(nm_plan(_comparable(rows), base)) if base else "",
                        "problem": _problem(rows, base) if base else ""})
    return jsonify({"netplan": netplan_text(rows, mask=True), "problem": check_all(rows)})


@network_bp.route("/api/ifaces/apply", methods=["POST"])
@login_required
def apply_ifaces():
    err = _editable()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    back, rows = backend(), _rows()
    base = _nm_base() if back == "nm" else []
    if back == "nm" and not base:
        return jsonify({"error": _("nothing was changed")}), 409
    problem = _problem(rows, base)
    if problem:
        return jsonify({"error": problem}), 400
    takeover, by = not back, session.get("username", "")
    if takeover and not svc.flag(d.get("accept_losses")):
        serious = [x for x in losses(rows) if x["serious"]]
        if serious:
            return jsonify({"error": _("Switching over would lose: %(losses)s", losses="; ".join(netlosses.lines(serious))),
                            "losses": serious}), 409
    if back == "netplan" and not svc.flag(d.get("overwrite")) and edited_outside():
        return jsonify({"error": _("%(file)s was changed outside ThothNAS, and applying would replace it", file=NETPLAN_FILE),
                        "edited": True}), 409
    return task_response(start_task("Network: taking over" if takeover else "Network settings",
                                    lambda task: apply_interfaces(task, takeover, by)))


@network_bp.route("/api/ifaces/hand-back", methods=["POST"])
@login_required
def hand_back_ifaces():
    if not _managed():
        return jsonify({"error": _("ThothNAS doesn't manage the network")}), 409
    if pending():
        return jsonify({"error": _("a change is waiting to be kept or undone first")}), 409
    by = session.get("username", "")
    return task_response(start_task("Network: handing back", lambda task: hand_back(task, by)))


@network_bp.route("/api/ifaces/confirm", methods=["POST"])
@login_required
def confirm_ifaces():
    p = pending()
    if not p:
        return jsonify({"error": _("nothing to keep")}), 404
    if not p.get("applied"):
        return jsonify({"error": _("the change is still being applied")}), 409
    confirm()
    return jsonify({"ok": True})


@network_bp.route("/api/ifaces/revert", methods=["POST"])
@login_required
def revert_ifaces():
    """Undo a change waiting to be kept, now instead of when the timer runs out."""
    if not pending():
        return jsonify({"error": _("nothing to undo")}), 404
    _rollback_now()
    return jsonify({"ok": True})


@network_bp.route("/api/ifaces/discard", methods=["POST"])
@login_required
def discard_ifaces():
    """Forget edits that weren't applied: back to the applied settings, or
    to nothing before taking over."""
    if pending():
        return jsonify({"error": _("a change is waiting to be kept or undone first")}), 409
    _replace_rows(_applied_rows() if _managed() else [])
    svc.save_settings(PREFIX, {"nm_base": ""})
    return jsonify({"ok": True})

# --- Wi-Fi routes ---

@network_bp.route("/api/wifi")
@login_required
def wifi_state():
    ifs = {i["name"]: i for i in interfaces()}
    cards = [{"name": n, "up": ifs[n]["up"], "link": wifi_link(n)} for n in sorted(wifi_cards())]
    return jsonify({"installed": is_installed("wifi"), "cards": cards})


def _wifi_row(card):
    """(row, None) for the card's interface row, made when the card is new
    to the settings; (None, error reply) when its networks can't be edited."""
    err = _start_edit()
    if err:
        return None, err
    if card not in wifi_cards():
        return None, (jsonify({"error": _("%(name)s isn't a Wi-Fi card in this machine", name=card)}), 404)
    rows = _rows()
    if not _managed() and not rows:
        return None, (jsonify({"error": _("set up the interfaces first")}), 409)
    row = next((r for r in rows if r["name"] == card), None)
    if row and row["kind"] != "wifi":
        return None, (jsonify({"error": _("%(name)s is set up as another kind of interface", name=card)}), 409)
    if not row:
        with get_db() as conn:
            conn.execute("INSERT INTO network_ifaces (name, kind, ipv4, ipv6, wifi) VALUES (?, 'wifi', 'dhcp', 'auto', '')",
                         (card,))
        row = next(r for r in _rows() if r["name"] == card)
    return row, None


def _save_wifi(row, w):
    with get_db() as conn:
        conn.execute("UPDATE network_ifaces SET wifi = ? WHERE id = ?", (_wifi_json(w), row["id"]))


@network_bp.route("/api/wifi/<card>/scan", methods=["POST"])
@login_required
def wifi_scan_route(card):
    if card not in wifi_cards():
        return jsonify({"error": _("%(name)s isn't a Wi-Fi card in this machine", name=card)}), 404
    nets, err = wifi_scan(card)
    return (jsonify({"error": err}), 500) if err else jsonify({"networks": nets})


@network_bp.route("/api/wifi/<card>", methods=["PUT"])
@login_required
def wifi_country(card):
    row, err = _wifi_row(card)
    if err:
        return err
    country = str((request.get_json(silent=True) or {}).get("country") or "").strip().upper()
    if country and not COUNTRY_RE.match(country):
        return jsonify({"error": _("the country is a two-letter code, such as DE or US")}), 400
    w = _wifi(row)
    w["country"] = country
    _save_wifi(row, w)
    return jsonify({"ok": True})


@network_bp.route("/api/wifi/<card>/networks", methods=["POST"])
@network_bp.route("/api/wifi/<card>/networks/<int:index>", methods=["PUT"])
@login_required
def save_wifi_network(card, index=None):
    row, err = _wifi_row(card)
    if err:
        return err
    w = _wifi(row)
    if index is not None and not 0 <= index < len(w["networks"]):
        return jsonify({"error": _("no such Wi-Fi network")}), 404
    old = w["networks"][index] if index is not None else None
    try:
        n = wifi_network_values(request.get_json(silent=True) or {}, old)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if backend() == "nm":
        if n["password"] != n["password"].strip():
            # It's handed over in a line of text, which loses them
            return jsonify({"error": _("a password that starts or ends with a space can't be set here")}), 400
        # Which profile it is, and that NetworkManager has a password for it
        n.update({k: old[k] for k in ("uuid", "saved") if k in old} if old else {})
    if any(x["ssid"] == n["ssid"] for i, x in enumerate(w["networks"]) if i != index):
        return jsonify({"error": _("%(ssid)s is already saved", ssid=n["ssid"])}), 409
    if index is None:
        w["networks"].append(n)
    else:
        w["networks"][index] = n
    _save_wifi(row, w)
    return jsonify({"ok": True})


@network_bp.route("/api/wifi/<card>/networks/<int:index>", methods=["DELETE"])
@login_required
def delete_wifi_network(card, index):
    row, err = _wifi_row(card)
    if err:
        return err
    w = _wifi(row)
    if not 0 <= index < len(w["networks"]):
        return jsonify({"error": _("no such Wi-Fi network")}), 404
    del w["networks"][index]
    _save_wifi(row, w)
    return jsonify({"ok": True})


# --- Where services listen (svc.register_listener) ---

@network_bp.route("/api/listen")
@login_required
def get_listen():
    services = [{"id": l["id"], "name": l["name"], "note": l["note"], "single": l["single"],
                 "listen": svc.listen_names(l["prefix"]), "active": any(svc.active(u) for u in l["units"])}
                for l in svc.LISTENERS.values() if is_installed(l["feature"])]
    web = load_config().interfaces.split()
    keep = set(web).union(*(sv["listen"] for sv in services))
    return jsonify({"services": sorted(services, key=lambda sv: sv["name"].lower()), "web": web,
                    "interfaces": svc.interface_choices(keep)})


@network_bp.route("/api/listen/<sid>", methods=["PUT"])
@login_required
def put_listen(sid):
    l = svc.LISTENERS.get(sid)
    if not l:
        return jsonify({"error": _("no such service")}), 404
    if not is_installed(l["feature"]):
        return jsonify({"error": _("%(name)s isn't installed", name=l['name'])}), 409
    names = (request.get_json(silent=True) or {}).get("interfaces") or []
    if not isinstance(names, list):
        return jsonify({"error": _("interfaces is a list of names")}), 400
    names = sorted({str(n) for n in names})
    problem = svc.check_names(names, l["single"])
    if problem:
        return jsonify({"error": problem}), 400
    svc.save_settings(l["prefix"], {"listen": " ".join(names)})
    return task_response(start_task(f"{l['name']}: network interfaces", l["apply"]))


# --- Configuration restore (restore.py) ---

def restore_interfaces(write) -> int:
    """Set the interfaces up as on the old system, without the confirm step
    (nobody's watching a restore). Only when every network card the settings
    name is in this machine; otherwise the network is left as it is."""
    if not _managed():
        return 0
    rows = _rows()
    problem = check_all(rows) or manage_reason()
    if problem:
        write(f"The network interfaces were left as they are: {problem}. Set them up again on the Network page.\n")
        return 1
    task = WriteTask(write)
    try:
        if not os.path.exists(NETPLAN_FILE):
            p = _snapshot(True)
            _keep_original(p)
            shutil.rmtree(BEFORE, ignore_errors=True)
            _take_over(task, p)
        _write(NETPLAN_FILE, netplan_text(rows))
        os.chmod(NETPLAN_FILE, 0o600)
        svc.save_settings(PREFIX, {"written": _fingerprint(netplan_config(rows))})
        rc, out, err = _run("netplan", "apply", timeout=120)
        write(f"Network interfaces: {'set up' if rc == 0 else (err or out).strip()}\n")
        return rc
    except Exception as e:
        write(f"Network interfaces: {e}\n")
        return 1


def restore_apply(write) -> int:
    # The host name and time zone come back with the restore's own option
    rcs = [restore_interfaces(write), apply_dns(write), apply_ntp(write), apply_hosts(write)]
    return next((rc for rc in rcs if rc), 0)


register_apply("network", restore_apply, "services")
svc.register_listener("timeserver", "Time server (NTP)", "chrony", SERVE_PREFIX, _apply_serve, units=["chrony"],
                      by_address=True, note="Only used when other machines set their clocks from this NAS.")
