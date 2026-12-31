#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""What taking over the network would lose. ThothNAS sets up addresses, one
gateway per family, bridges, bonds, VLANs and Wi-Fi; anything else in the
settings it replaces (static routes, commands run when an interface comes up,
a changed MAC address...) isn't carried over. The page says so before the
switch, because the timed undo only catches a network that stopped working,
not a route nobody misses until next week.

Each loss is {"name", "text", "file", "serious"}. Serious ones change what
the NAS can reach or how it's found, and have to be accepted. Values are left
out of the text on purpose: they can hold passwords."""

import fnmatch
import glob
import ipaddress
import json
import os
import re

import yaml

from i18n import gettext as _
from modules import svc

INTERFACES = "/etc/network/interfaces"
INTERFACES_D = "/etc/network/interfaces.d"
NETPLAN_DIR = "/etc/netplan"
NETWORKD_DIR = "/etc/systemd/network"

HOOKS = ("pre-up", "up", "post-up", "down", "pre-down", "post-down")
# ifupdown's options that the import carries over or that no longer mean
# anything with netplan. ifupdown2 writes bridge-ports, ifupdown bridge_ports.
IFUPDOWN_KNOWN = re.compile(
    r"^(?:address|netmask|broadcast|network|gateway|mtu|dns-.+|wpa-.+|vlan-raw-device|vlan-id"
    r"|bridge-(?:ports|stp|fd|waitport|maxwait|hello|maxage)"
    r"|bond-(?:mode|slaves|master|miimon|lacp-rate|xmit-hash-policy)|accept-ra|autoconf|hostname|client|request-prefix)$")
IFUPDOWN_SERIOUS = re.compile(r"^(?:hwaddress|pointopoint|bridge-(?:vlan-aware|vids|pvid|access)|vrf.*|tunnel.*)$")
IFUPDOWN_METHODS = ("static", "dhcp", "manual", "auto")
# netplan's settings that are carried over
NETPLAN_SECTIONS = ("ethernets", "wifis", "bonds", "vlans", "bridges")
NETPLAN_KNOWN = {"dhcp4", "dhcp6", "accept-ra", "addresses", "gateway4", "gateway6", "routes", "nameservers", "mtu",
                 "wakeonlan", "optional", "optional-addresses", "interfaces", "parameters", "id", "link", "access-points",
                 "regulatory-domain", "link-local", "match", "set-name", "renderer", "critical", "networkmanager",
                 "dhcp-identifier", "ignore-carrier", "activation-mode"}
NETPLAN_SERIOUS = {"routing-policy", "macaddress", "auth", "openvswitch", "dhcp4-overrides", "dhcp6-overrides",
                   "embedded-switch-mode", "virtual-function-count"}
NETPLAN_PARAMETERS = {"mode", "stp", "forward-delay", "mii-monitor-interval", "lacp-rate", "transmit-hash-policy"}


def _read(path) -> str:
    try:
        with open(path) as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return ""


def _json(*cmd) -> list:
    rc, out, _x = svc.capture(cmd, timeout=15)
    try:
        return json.loads(out) if rc == 0 and out.strip() else []
    except ValueError:
        return []


def _loss(name, text, file="", serious=True) -> dict:
    return {"name": name, "text": text, "file": file, "serious": serious}


def stanzas(text) -> list:
    """The iface stanzas of an interfaces file: [(name, family, method, [(option, value)])]."""
    out, options = [], None
    for line in text.replace("\\\n", " ").splitlines():
        words = line.split(None, 1)
        if not words or words[0].startswith("#"):
            continue
        if words[0] == "iface":
            parts = line.split() + ["", "", ""]
            options = []
            out.append((parts[1], parts[2], parts[3], options))
        elif words[0] in ("auto", "mapping", "source", "source-directory", "source-dir", "rename", "template",
                          "no-auto-down", "no-scripts") or words[0].startswith("allow-"):
            options = None
        elif options is not None:
            options.append((words[0], words[1].strip() if len(words) > 1 else ""))
    return out


def ifupdown(names) -> list:
    """Losses in ifupdown's files."""
    out = []
    for path in [INTERFACES] + sorted(glob.glob(os.path.join(INTERFACES_D, "*"))):
        for name, family, method, options in stanzas(_read(path)):
            # eth0:1 is an old way to give eth0 another address
            name = name.partition(":")[0]
            if name == "lo":
                # Commands hung on lo run at every start too
                options = [(k, v) for k, v in options if k in HOOKS]
            elif name not in names:
                out.append(_loss(name, _("the whole interface: ThothNAS doesn't set up this kind"), path))
                continue
            elif family in ("inet", "inet6") and method not in IFUPDOWN_METHODS:
                out.append(_loss(name, _("its connection type (%(method)s)", method=method), path))
            hooks = [k for k, _v in options if k in HOOKS]
            if hooks:
                out.append(_loss(name, _("commands run when it goes up or down (%(names)s)",
                                         names=", ".join(dict.fromkeys(hooks))), path))
            for key, _value in options:
                option = key.replace("_", "-")
                if key not in HOOKS and not IFUPDOWN_KNOWN.match(option):
                    serious = bool(IFUPDOWN_SERIOUS.match(option))
                    out.append(_loss(name, _("a changed MAC address") if option == "hwaddress"
                                     else _("the option %(name)s", name=key), path, serious))
    return out


def netplan(names, skip="") -> list:
    """Losses in netplan's files, except ThothNAS's own (skip)."""
    out = []
    for path in sorted(glob.glob(os.path.join(NETPLAN_DIR, "*.yaml")) + glob.glob(os.path.join(NETPLAN_DIR, "*.yml"))):
        if path == skip:
            continue
        try:
            net = (yaml.safe_load(_read(path)) or {}).get("network") or {}
            sections = {k: v for k, v in net.items() if isinstance(v, dict)}
        except (yaml.YAMLError, AttributeError):
            out.append(_loss(os.path.basename(path), _("the whole file, which can't be read as YAML"), path))
            continue
        for section, devices in sections.items():
            if section not in NETPLAN_SECTIONS:
                out += [_loss(str(d), _("the whole interface: ThothNAS doesn't set up this kind"), path)
                        for d in devices]
                continue
            for dev, c in devices.items():
                c = c if isinstance(c, dict) else {}
                dev = str(c.get("set-name") or dev)
                if dev not in names and section in ("bonds", "bridges", "vlans"):
                    out.append(_loss(dev, _("the whole interface: no network card is connected to it"), path))
                    continue
                for key in c:
                    if key not in NETPLAN_KNOWN:
                        out.append(_loss(dev, _("a changed MAC address") if key == "macaddress"
                                         else _("the option %(name)s", name=key), path, key in NETPLAN_SERIOUS))
                # Also those on a card that's unplugged, which live() can't see
                routes = [str(r["to"]) for r in c.get("routes") or [] if isinstance(r, dict) and r.get("to")
                          and (str(r["to"]) not in ("default", "0.0.0.0/0", "::/0") or "table" in r)]
                if routes:
                    out.append(_loss(dev, _("static routes to %(networks)s", networks=", ".join(routes)), path))
                parameters = c.get("parameters") if isinstance(c.get("parameters"), dict) else {}
                out += [_loss(dev, _("the option %(name)s", name=k), path, False)
                        for k in parameters if k not in NETPLAN_PARAMETERS]
    return out


def networkd(names) -> list:
    """networkd's own files stay where they are, and one that names an
    interface wins over netplan's or adds to it, so it has to go by hand."""
    out = []
    for path in sorted(glob.glob(os.path.join(NETWORKD_DIR, "*.network"))):
        match = re.search(r"^\[Match\]\s*$(.*?)(?=^\[|\Z)", _read(path), re.M | re.S)
        patterns = " ".join(re.findall(r"^\s*Name\s*=\s*(.+)$", match.group(1), re.M)).split() if match else []
        out += [_loss(n, _("nothing, but this file sets it up too and may win over ThothNAS's settings; "
                           "move it away first"), path)
                for n in sorted(names) if any(fnmatch.fnmatch(n, p) for p in patterns if not p.startswith("!"))]
    return out


def _network(dst):
    try:
        return ipaddress.ip_network(dst)
    except ValueError:
        return None


def live(rows) -> list:
    """Losses that show in the running network, wherever they were set up."""
    out = []
    names = {r["name"]: r for r in rows}
    gateways = {(r["name"], r[k]) for r in rows for k in ("gateway4", "gateway6") if r[k]}
    for family in ("-4", "-6"):
        found = {}
        for r in _json("ip", "-j", family, "route", "show", "table", "main"):
            dev, dst = r.get("dev", ""), str(r.get("dst", ""))
            # What the kernel, DHCP and router advertisements add comes back by itself
            # (ip leaves the protocol out for "boot", a route added by hand)
            if dev not in names or r.get("protocol", "boot") not in ("static", "boot"):
                continue
            if dst == "default":
                if (dev, r.get("gateway", "")) not in gateways and names[dev]["ipv4" if family == "-4" else "ipv6"] == "static":
                    out.append(_loss(dev, _("another gateway (%(gateway)s)", gateway=r.get("gateway", ""))))
            elif not (_network(dst) and _network(dst).is_multicast):
                found.setdefault(dev, []).append(dst)
        out += [_loss(dev, _("static routes to %(networks)s", networks=", ".join(d))) for dev, d in found.items()]
    if any(r.get("priority") not in (0, 32766, 32767) and r.get("table") not in ("local", "main", "default")
           and r.get("protocol") != "kernel" for r in _json("ip", "-j", "rule", "show")):
        out.append(_loss("", _("routing rules (ip rule), if the network settings made them"), serious=False))
    for link in _json("ip", "-j", "-d", "addr", "show"):
        name = link.get("ifname", "")
        if name not in names:
            continue
        info = link.get("linkinfo") or {}
        # A bond gives its cards one MAC address, which is no setting of theirs
        if names[name]["kind"] == "ethernet" and link.get("permaddr") and not link.get("master"):
            out.append(_loss(name, _("a changed MAC address")))
        if (info.get("info_data") or {}).get("vlan_filtering"):
            out.append(_loss(name, _("VLAN filtering on the bridge")))
        v4 = [a for a in link.get("addr_info", []) if a.get("family") == "inet"]
        if any(a.get("dynamic") for a in v4) and not all(a.get("dynamic") for a in v4):
            out.append(_loss(name, _("its address from DHCP: it has fixed addresses too, and only those are kept")))
    return out


def given_names(names) -> dict:
    """Cards of these whose name comes from netplan's settings (set-name, as
    cloud images have it), with what they'd be called without them."""
    out = {}
    set_names = set()
    for path in glob.glob(os.path.join(NETPLAN_DIR, "*.yaml")) + glob.glob(os.path.join(NETPLAN_DIR, "*.yml")):
        try:
            net = (yaml.safe_load(_read(path)) or {}).get("network") or {}
            for section in ("ethernets", "wifis"):
                set_names |= {str(c["set-name"]) for c in (net.get(section) or {}).values()
                              if isinstance(c, dict) and c.get("set-name")}
        except (yaml.YAMLError, AttributeError):
            continue
    for name in sorted(set_names & set(names)):
        rc, text, _x = svc.capture(["udevadm", "info", "-q", "property", f"/sys/class/net/{name}"], timeout=15)
        own = dict(re.findall(r"^ID_NET_NAME_(\w+)=(.+)$", text, re.M)) if rc == 0 else {}
        # With net.ifnames=0 udev names nothing and the kernel's eth0 stays
        if own and name not in own.values() and "net.ifnames=0" not in _read("/proc/cmdline"):
            # The order udev picks them in
            out[name] = next((own[k] for k in ("FROM_DATABASE", "ONBOARD", "SLOT", "PATH") if k in own),
                             min(own.values()))
    return out


def permanent_mac(name) -> str:
    """The card's own MAC address, also when it uses another one now."""
    for link in _json("ip", "-j", "-d", "link", "show", "dev", name):
        mac = str(link.get("permaddr") or link.get("address") or "").lower()
        if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) and mac != "00:00:00:00:00:00":
            return mac
    return ""


def renamed(rows) -> list:
    """Cards that would be called something else after a restart, so that
    ThothNAS's settings wouldn't fit any card. With a row's mac they keep the name."""
    return [_loss(name, _("its name, which the old settings gave it: after a restart it would be called "
                          "something else, such as %(name)s", name=new))
            for name, new in given_names({r["name"] for r in rows if not r.get("mac")}).items()]


def wifi(rows, link) -> list:
    """Cards on a Wi-Fi network that wasn't imported; link(card) is what a card is connected to."""
    out = []
    for r in rows:
        if r["kind"] != "wifi":
            continue
        now = link(r["name"])
        try:
            saved = {n.get("ssid") for n in json.loads(r["wifi"] or "{}").get("networks", [])}
        except (ValueError, AttributeError):
            saved = set()
        if now and now.get("ssid") and now["ssid"] not in saved:
            out.append(_loss(r["name"], _("the Wi-Fi network it's on now, %(ssid)s: ThothNAS can't set up its kind of "
                                          "login, or didn't find its password", ssid=now["ssid"])))
    return out


def find(rows, link, skip="") -> list:
    """Everything taking over with these rows would lose, serious ones first."""
    names = {r["name"] for r in rows}
    seen, out = set(), []
    for loss in live(rows) + renamed(rows) + wifi(rows, link) + ifupdown(names) + netplan(names, skip) + networkd(names):
        key = (loss["name"], loss["text"])
        if key not in seen:
            seen.add(key)
            out.append(loss)
    return sorted(out, key=lambda x: not x["serious"])


def lines(losses) -> list:
    """The losses as plain lines, for a terminal."""
    return [f"{x['name'] + ': ' if x['name'] else ''}{x['text']}{' (' + x['file'] + ')' if x['file'] else ''}"
            for x in losses]
