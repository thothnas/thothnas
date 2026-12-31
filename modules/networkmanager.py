#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""NetworkManager, for the Network page (modules/network.py) on systems it
runs: desktops, Armbian, Raspberry Pi OS.

ThothNAS doesn't take anything over here. The profiles are read from
NetworkManager each time, shown as the page's interface rows, and a change
sets only the properties behind the fields that changed. Everything else in a
profile (static routes, a zone, a changed MAC address) stays, and nmtui, the
desktop's settings and this page can be used side by side.

rows() reads, plan() compares the edited rows with the ones the editing
started from and lists what to do, and apply() does it with nmcli. Undoing is
tn-network-rollback's job: it puts the profile files back (snapshot())."""

import json
import os
import re
import shlex
import shutil
import tempfile
import time

from i18n import gettext as _
from modules import svc

PROFILES = "/etc/NetworkManager/system-connections"
DNS_DROPIN = "/etc/NetworkManager/conf.d/thothnas-dns.conf"
# NetworkManager's types -> the page's kinds
TYPES = {"802-3-ethernet": "ethernet", "802-11-wireless": "wifi", "bridge": "bridge", "bond": "bond", "vlan": "vlan"}
ADD_TYPES = {"ethernet": "ethernet", "wifi": "wifi", "bridge": "bridge", "bond": "bond", "vlan": "vlan"}
IPV4 = {"auto": "dhcp", "manual": "static"}
IPV6 = {"auto": "auto", "dhcp": "dhcp", "manual": "static"}
KEY_MGMT = {"psk": "wpa-psk", "sae": "sae"}
SEC = "802-11-wireless-security"
UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
# Interfaces come up in this order, so that what others are part of is there first
ORDER = ("bridge", "bond", "ethernet", "wifi", "vlan")
WAIT_SECONDS = 30


def _nmcli(*args, timeout=30, input=None, home=None):
    # Its messages and states are compared, so never translated
    env = dict(os.environ, LC_ALL="C.UTF-8", **({"HOME": home} if home else {}))
    return svc.capture(["nmcli", *args], timeout=timeout, env=env, input=input)


def _split(text) -> list:
    return [n for n in re.split(r"[\s,]+", text or "") if n]


# --- Reading ---

def running() -> bool:
    return bool(shutil.which("nmcli")) and svc.active("NetworkManager")


def devices() -> dict:
    """{device: state}, such as "connected", "unavailable" or "unmanaged"."""
    rc, out, _x = _nmcli("-t", "-e", "no", "-f", "DEVICE,STATE", "device")
    return dict(line.split(":", 1) for line in out.splitlines() if ":" in line) if rc == 0 else {}


def _managed(state) -> bool:
    # "connected (externally)": another program set it up and NetworkManager only watches
    return bool(state) and state != "unmanaged" and "externally" not in state


def runs_network(interfaces, gateways) -> bool:
    """Whether NetworkManager is what sets up the network here: it can run
    next to ifupdown or networkd and leave the cards to them."""
    states = devices()
    cards = {i["name"] for i in interfaces if i["physical"]}
    ours = cards | {i["name"] for i in interfaces if i.get("kind") in ("Bridge", "Bond", "VLAN")}
    if any(g["dev"] in ours and not _managed(states.get(g["dev"])) for g in gateways):
        return False
    return any(_managed(states.get(c)) for c in cards)


def profiles() -> dict:
    """{uuid: properties} of the kinds of connection the page sets up, with
    "device" (where it's active) and "file". No passwords are asked for."""
    rc, out, _x = _nmcli("-t", "-e", "no", "-f", "UUID,TYPE,DEVICE,FILENAME", "connection", "show")
    states = devices()
    found = {}
    for line in out.splitlines() if rc == 0 else []:
        uuid, kind, device, path = (line.split(":", 3) + ["", "", ""])[:4]
        # docker0 and libvirt's bridges get a profile too while they're up
        if kind not in TYPES or (device and not _managed(states.get(device))):
            continue
        rc, text, _x = _nmcli("-t", "-e", "no", "connection", "show", "uuid", uuid)
        if rc == 0:
            p = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
            p.update({"uuid": uuid, "device": device, "file": path, "kind": TYPES[kind]})
            found[uuid] = p
    return found


def _name(p) -> str:
    return p.get("connection.interface-name") or p["device"]


def _master(p, found) -> str:
    """The bridge or bond a profile is in, by name (NetworkManager also takes its UUID)."""
    master = p.get("connection.controller") or p.get("connection.master") or ""
    return _name(found[master]) if master in found else master


def _priority(p) -> int:
    try:
        return int(p.get("connection.autoconnect-priority") or 0)
    except ValueError:
        return 0


def _card_profiles(card, kind, mac, found) -> list:
    """The profiles a card can use, the one in use first, then as NetworkManager would choose."""
    def fits(p):
        if p["device"]:
            if p["device"] == card:
                return True
            if kind == "ethernet":
                return False
        name, bound = p.get("connection.interface-name"), p.get(
            "802-3-ethernet.mac-address" if kind == "ethernet" else "802-11-wireless.mac-address")
        return (not name or name == card) and (not bound or bound.lower() == mac.lower())
    mine = [p for p in found.values() if p["kind"] == kind and fits(p)]
    return sorted(mine, key=lambda p: (p["device"] != card, p.get("connection.interface-name") != card,
                                       -_priority(p), p.get("connection.id", "")))


def _kept(p) -> list:
    """What a profile also sets that the page has no field for, in words. It stays."""
    get = lambda key: p.get(key) or ""
    out = []
    if get("ipv4.routes") or get("ipv6.routes"):
        out.append(_("static routes"))
    if get("ipv4.routing-rules") or get("ipv6.routing-rules"):
        out.append(_("routing rules"))
    if get("ipv4.dns") or get("ipv6.dns"):
        out.append(_("DNS servers"))
    if get("802-3-ethernet.cloned-mac-address") or get("802-11-wireless.cloned-mac-address"):
        out.append(_("a changed MAC address"))
    if "shared" in (get("ipv4.method"), get("ipv6.method")):
        out.append(_("sharing its connection with others"))
    if get("ipv4.method") == "auto" and get("ipv4.addresses"):
        out.append(_("a fixed address next to DHCP"))
    if get("802-1x.eap"):
        out.append(_("a login to the network (802.1X)"))
    if get("bridge.vlan-filtering") == "yes":
        out.append(_("VLAN filtering"))
    return out


def _bond_mode(p) -> str:
    mode = dict(o.split("=", 1) for o in (p.get("bond.options") or "").split(",") if "=" in o).get("mode", "")
    numbers = ("balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb")
    return numbers[int(mode)] if mode.isdigit() and int(mode) < len(numbers) else mode or "balance-rr"


def _mtu(p):
    value = p.get("802-11-wireless.mtu" if p["kind"] == "wifi" else "802-3-ethernet.mtu") or ""
    return int(value) if value.isdigit() and int(value) else None


def _addressing(p) -> dict:
    v4, v6 = IPV4.get(p.get("ipv4.method"), "none"), IPV6.get(p.get("ipv6.method"), "off")
    return {"ipv4": v4, "ipv6": v6,
            "addresses4": " ".join(_split(p.get("ipv4.addresses"))) if v4 == "static" else "",
            "gateway4": p.get("ipv4.gateway") or "" if v4 == "static" else "",
            "addresses6": " ".join(_split(p.get("ipv6.addresses"))) if v6 == "static" else "",
            "gateway6": p.get("ipv6.gateway") or "" if v6 == "static" else ""}


def _wifi_network(p) -> dict | None:
    """A profile as one of the page's Wi-Fi networks, or None for kinds it
    can't set up. The password stays with NetworkManager ("saved")."""
    key_mgmt = p.get(f"{SEC}.key-mgmt") or ""
    security = {"": "none", "wpa-psk": "psk", "sae": "sae"}.get(key_mgmt)
    if not security or p.get("802-11-wireless.mode") not in ("", None, "infrastructure"):
        return None
    return {"ssid": p.get("802-11-wireless.ssid", ""), "security": security, "password": "", "saved": security != "none",
            "hidden": p.get("802-11-wireless.hidden") == "yes", "uuid": p["uuid"]}


def rows(interfaces, found=None) -> list:
    """The network as NetworkManager has it, as the page's interface rows,
    with "kept": what else a profile sets."""
    found = profiles() if found is None else found
    states = devices()
    out = []
    empty = {"members": "", "vlan_id": None, "vlan_link": "", "bond_mode": "active-backup", "stp": 0, "ipv4": "none",
             "addresses4": "", "gateway4": "", "ipv6": "off", "addresses6": "", "gateway6": "", "mtu": None, "wol": 0,
             "wifi": "", "uuid": "", "kept": []}
    used = set()
    cards = [i for i in interfaces if i["physical"] and _managed(states.get(i["name"]))]
    # Cards with a profile in use choose first, so a spare one can't claim it
    for i in sorted(cards, key=lambda i: (not any(p["device"] == i["name"] for p in found.values()), i["name"])):
        name, kind = i["name"], "wifi" if i.get("kind") == "Wi-Fi" else "ethernet"
        mine = [p for p in _card_profiles(name, kind, i.get("mac", ""), found) if kind == "wifi" or p["uuid"] not in used]
        row = dict(empty, name=name, kind=kind)
        if kind == "wifi":
            networks = sorted((n for n in map(_wifi_network, mine) if n), key=lambda n: (n["ssid"], n["uuid"]))
            row.update(wifi=json.dumps({"country": "", "networks": networks}, sort_keys=True), ipv4="dhcp", ipv6="auto")
        if mine:
            p = mine[0]
            used.add(p["uuid"])
            row.update(_addressing(p), uuid=p["uuid"], mtu=_mtu(p), kept=_kept(p), master=_master(p, found),
                       wol=int(kind == "ethernet" and "magic" in (p.get("802-3-ethernet.wake-on-lan") or "")))
        out.append(row)
    best = {}
    for p in sorted(found.values(), key=lambda p: (not p["device"], -_priority(p))):
        if p["kind"] in ("bridge", "bond", "vlan") and _name(p):
            best.setdefault(_name(p), p)
    for name, p in best.items():
        parent = p.get("vlan.parent") or ""
        vlan_id = p.get("vlan.id") or ""
        out.append(dict(empty, name=name, kind=p["kind"], uuid=p["uuid"], **_addressing(p), mtu=_mtu(p), kept=_kept(p),
                        bond_mode=_bond_mode(p) if p["kind"] == "bond" else "active-backup",
                        stp=int(p["kind"] == "bridge" and p.get("bridge.stp") == "yes"),
                        vlan_id=int(vlan_id) if p["kind"] == "vlan" and vlan_id.isdigit() else None,
                        vlan_link=(_name(found[parent]) if parent in found else parent) if p["kind"] == "vlan" else "",
                        master=_master(p, found)))
    masters = {r["name"]: r.pop("master", "") for r in out}
    for r in out:
        r["members"] = " ".join(sorted(n for n, m in masters.items() if m == r["name"]))
        if masters[r["name"]]:
            # Its addresses are the bridge's or bond's
            r.update(ipv4="none", ipv6="off", addresses4="", gateway4="", addresses6="", gateway6="")
    return sorted(out, key=lambda r: r["name"])


# --- What an edit changes ---

def _parent(name, rows):
    return next((r for r in rows if name in _split(r["members"])), None)


def _ip_properties(r) -> dict:
    method6 = {"auto": "auto", "dhcp": "dhcp", "static": "manual"}.get(r["ipv6"], "disabled")
    return {"ipv4.addresses": ",".join(_split(r["addresses4"])), "ipv4.gateway": r["gateway4"] or "",
            "ipv4.method": {"dhcp": "auto", "static": "manual"}.get(r["ipv4"], "disabled"),
            "ipv6.addresses": ",".join(_split(r["addresses6"])), "ipv6.gateway": r["gateway6"] or "",
            "ipv6.method": method6}


def _bond_options(mode) -> str:
    return f"mode={mode},miimon=100" + (",lacp_rate=fast,xmit_hash_policy=layer3+4" if mode == "802.3ad" else "")


def properties(r, rows) -> dict:
    """The properties behind a row's fields, in the order nmcli can set them."""
    kind, p = r["kind"], {}
    if kind == "bridge":
        p["bridge.stp"] = "yes" if r["stp"] else "no"
    elif kind == "bond":
        p["bond.options"] = _bond_options(r["bond_mode"])
    elif kind == "vlan":
        p.update({"vlan.parent": r["vlan_link"], "vlan.id": str(r["vlan_id"])})
    if kind != "wifi":
        p["connection.interface-name"] = r["name"]
        parent = _parent(r["name"], rows)
        p.update({"connection.master": parent["name"] if parent else "",
                  "connection.slave-type": parent["kind"] if parent else ""})
        if not parent:
            p.update(_ip_properties(r))
    else:
        p.update(_ip_properties(r))
    p["802-11-wireless.mtu" if kind == "wifi" else "802-3-ethernet.mtu"] = str(r["mtu"] or 0)
    if kind == "ethernet":
        p["802-3-ethernet.wake-on-lan"] = "magic" if r["wol"] else "default"
    return p


def _networks(r) -> list:
    try:
        return json.loads(r["wifi"] or "{}").get("networks") or []
    except (ValueError, AttributeError):
        return []


def _wifi_properties(n) -> dict:
    p = {"802-11-wireless.ssid": n["ssid"], "802-11-wireless.hidden": "yes" if n.get("hidden") else "no"}
    if n["security"] != "none":
        p[f"{SEC}.key-mgmt"] = KEY_MGMT[n["security"]]
    return p


def _changed(new, old) -> dict:
    return {k: v for k, v in new.items() if old.get(k) != v}


def _touched(names, *lists) -> set:
    """names, and what has to come up again with them: what's in a bridge or
    bond, and the VLANs on an interface."""
    names = set(names)
    while True:
        more = {m for rows in lists for r in rows if r["name"] in names for m in _split(r["members"])}
        more |= {r["name"] for rows in lists for r in rows if r["kind"] == "vlan" and r["vlan_link"] in names}
        if more <= names:
            return names
        names |= more


def plan(base, rows, found, dns=()) -> dict:
    """What takes the profiles from base to rows: {"steps", "touched", "uuids"},
    the last being the profile each interface was edited through.
    dns are servers to give an interface that stops learning them by DHCP."""
    steps, direct = [], set()
    old_rows = {r["uuid"] or r["name"]: r for r in base}
    for r in sorted(rows, key=lambda r: ORDER.index(r["kind"])):
        old = old_rows.pop(r.get("uuid") or r["name"], None)
        new_p = properties(r, rows)
        old_p = properties(old, base) if old else {}
        diff = _changed(new_p, old_p)
        fixed = r["ipv4"] == "static" and r["gateway4"] and (not old or old["ipv4"] != "static")
        if r["kind"] == "wifi":
            direct |= _plan_wifi(r, old, new_p, old_p, diff, dns if fixed else (), found, steps)
            continue
        if old and not diff:
            continue
        direct.add(r["name"])
        direct |= {old["name"]} if old else set()
        profile = found.get(r.get("uuid") or "")
        if fixed and dns and not (profile or {}).get("ipv4.dns"):
            diff["ipv4.dns"] = ",".join(dns)
        if profile:
            # "Wired connection 1" fits any card; with this card's settings it belongs to this one
            if r["kind"] == "ethernet" and not profile.get("connection.interface-name"):
                diff["connection.interface-name"] = r["name"]
            steps.append({"op": "modify", "uuid": r["uuid"], "id": profile.get("connection.id", ""), "set": diff})
        else:
            if r["kind"] in ("bridge", "bond"):
                # Its cards come up with it after a restart
                new_p = {"connection.autoconnect-slaves": "1", **new_p}
            steps.append({"op": "add", "type": ADD_TYPES[r["kind"]], "id": r["name"], "ifname": r["name"],
                          "set": {k: v for k, v in {**new_p, **diff}.items() if v and k != "connection.interface-name"}})
    for old in old_rows.values():
        if old["uuid"]:
            steps.append({"op": "delete", "uuid": old["uuid"], "id": found.get(old["uuid"], {}).get("connection.id", ""),
                          "name": old["name"]})
        direct.add(old["name"])
    return {"steps": steps, "touched": _touched(direct, base, rows) if direct else set(),
            "uuids": {r["name"]: r["uuid"] for r in rows if r["kind"] != "wifi" and r.get("uuid")}}


def _plan_wifi(r, old, new_p, old_p, diff, dns, found, steps) -> set:
    """The steps for a Wi-Fi card, where each network is a profile with
    addresses of its own. Returns the card's name when it has to reconnect."""
    before = {n["uuid"]: n for n in (_networks(old) if old else []) if n.get("uuid")}
    active = next((u for u, p in found.items() if p["device"] == r["name"]), "")
    again = False
    for n in _networks(r):
        secret = n.get("password", "") if n["security"] != "none" else ""
        was = before.pop(n.get("uuid"), None)
        if was is None:
            values = {**_wifi_properties(n), **new_p, **({"ipv4.dns": ",".join(dns)} if dns else {})}
            steps.append({"op": "add", "type": "wifi", "id": n["ssid"], "ifname": r["name"], "secret": secret,
                          "set": {k: v for k, v in values.items() if v}})
            again |= not active
            continue
        profile = found.get(n["uuid"], {})
        changes = _changed(_wifi_properties(n), _wifi_properties(was))
        # A network with addresses unlike the card's was set up that way on purpose
        if diff and n["uuid"] in found and (n["uuid"] == r["uuid"] or
                                            _addressing(profile) == {k: old[k] for k in _addressing(profile)}):
            changes.update(diff)
            if dns and not profile.get("ipv4.dns"):
                changes["ipv4.dns"] = ",".join(dns)
        opened = n["security"] == "none" and was["security"] != "none"
        if changes or secret or opened:
            steps.append({"op": "modify", "uuid": n["uuid"], "id": profile.get("connection.id", ""), "set": changes,
                          "secret": secret, "open": opened})
            again |= n["uuid"] == active or not active
    for uuid, n in before.items():
        steps.append({"op": "delete", "uuid": uuid, "id": n["ssid"], "name": r["name"]})
        again |= uuid == active
    return {r["name"]} if again else set()


def conflicts(base, rows, now) -> list:
    """Names of interfaces that this edit changes and that were changed in
    NetworkManager since the editing started."""
    strip = lambda r: {k: v for k, v in r.items() if k not in ("kept", "id")} if r else None
    by = lambda rs: {r["name"]: r for r in rs}
    b, n, edited = by(base), by(now), by(rows)
    changed = {x for x in set(b) | set(n) if strip(b.get(x)) != strip(n.get(x))}
    mine = {x for x in set(b) | set(edited) if strip(b.get(x)) != strip(edited.get(x))}
    return sorted(changed & _touched(mine, base, rows)) if mine else []


def _command(step) -> list:
    """The step's nmcli arguments, without its Wi-Fi password."""
    values = [x for kv in step.get("set", {}).items() for x in kv]
    if step["op"] == "add":
        return ["connection", "add", "type", step["type"], "con-name", step["id"], "ifname", step["ifname"], *values]
    if step["op"] == "delete":
        return ["connection", "delete", "uuid", step["uuid"]]
    return ["connection", "modify", "uuid", step["uuid"], *values]


def describe(p) -> str:
    """The plan as commands, for the page. A Wi-Fi password is only mentioned."""
    out = []
    for step in p["steps"]:
        if step["op"] != "add":
            out.append(f"# {step['id']}")
        if step.get("open"):
            out.append(shlex.join(["nmcli", "connection", "modify", "uuid", step["uuid"], "remove", SEC]))
        if step["op"] != "modify" or step["set"]:
            out.append(shlex.join(["nmcli", *_command(step)]))
        if step.get("secret"):
            out.append("# " + _("and the new Wi-Fi password"))
    return "\n".join(out) + ("\n" if out else "")


# --- Changing ---

def persist(p, found):
    """Save the profiles about to change to disk. "Wired connection 1", made by
    NetworkManager itself, is only in memory: once changed it isn't made
    again, so an undo without a file to go back to would leave no network."""
    for step in p["steps"]:
        profile = found.get(step.get("uuid", ""))
        if not profile:
            continue
        path = profile["file"]
        if path.startswith("/etc/") or os.path.basename(path).startswith("netplan-"):
            continue
        rc, out, err = _nmcli("connection", "modify", "uuid", step["uuid"], "connection.id", step["id"])
        if rc:
            raise RuntimeError(f"{step['id']} couldn't be saved: {(err or out).strip()}")


def snapshot(folder, p, found) -> dict:
    """Copy the profile files to folder. What tn-network-rollback needs besides:
    the profiles to bring up again, bridges and bonds first."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for name in os.listdir(PROFILES) if os.path.isdir(PROFILES) else []:
        path = os.path.join(PROFILES, name)
        if os.path.isfile(path) and not os.path.islink(path):
            shutil.copy2(path, folder)
    active = [x for x in found.values() if x["device"] in p["touched"]]
    return {"up": [x["uuid"] for x in sorted(active, key=lambda x: ORDER.index(x["kind"]))]}


def _set_password(uuid, password):
    """Set a Wi-Fi password over stdin: as an argument everyone could see it
    in ps. nmcli's editor keeps a history in the home folder, so it gets one
    that goes away."""
    with tempfile.TemporaryDirectory() as home:
        _nmcli("connection", "edit", "uuid", uuid, home=home,
               input=f"set {SEC}.psk {password}\nsave persistent\nquit\nyes\n")
    # The editor's exit code says nothing about whether it was saved
    rc, out, _x = _nmcli("-s", "-e", "no", "-g", f"{SEC}.psk", "connection", "show", "uuid", uuid)
    if rc or out.rstrip("\n") != password:
        raise RuntimeError("NetworkManager didn't take the Wi-Fi password")


def apply(p, write):
    """Carry out the plan's steps. Raises RuntimeError when nmcli refuses one."""
    for step in p["steps"]:
        write({"add": f"Adding {step['id']}\n", "modify": f"Changing {step['id']}\n",
               "delete": f"Deleting {step['id']}\n"}[step["op"]])
        uuid = step.get("uuid", "")
        if step.get("open"):
            rc, out, err = _nmcli("connection", "modify", "uuid", uuid, "remove", SEC)
            if rc:
                raise RuntimeError(f"NetworkManager refused the change: {(err or out).strip()}")
        if step["op"] != "modify" or step["set"]:
            rc, out, err = _nmcli(*_command(step))
            if rc:
                raise RuntimeError(f"NetworkManager refused the change: {(err or out).strip()}")
            if step["op"] == "add":
                uuid = (re.search(r"\(([0-9a-f-]{36})\) successfully added", out) or ["", ""])[1]
        if step.get("secret"):
            if not UUID_RE.match(uuid):
                raise RuntimeError(f"{step['id']} was added, but not found again to set its password")
            _set_password(uuid, step["secret"])


def bring_up(p, interfaces, write):
    """Bring up what changed. Nothing waits for one interface before the next:
    a bridge only gets its address once its cards are in it."""
    found = profiles()
    cards = {i["name"] for i in interfaces if i["physical"]}
    want = set()
    for r in sorted(rows(interfaces, found), key=lambda r: ORDER.index(r["kind"])):
        # A card can have more profiles, and with its bridge gone NetworkManager
        # may have picked another one by now
        name, uuid = r["name"], p["uuids"].get(r["name"], r["uuid"])
        if uuid not in found:
            uuid = r["uuid"]
        if name not in p["touched"] or not uuid or (r["kind"] in ("ethernet", "wifi") and name not in cards):
            continue
        if r["kind"] == "wifi" and not found[uuid]["device"]:
            # Not connected: NetworkManager picks the network it can hear
            rc, out, err = _nmcli("--wait", "0", "device", "connect", name)
        else:
            rc, out, err = _nmcli("--wait", "0", "connection", "up", "uuid", uuid,
                                  *(["ifname", name] if r["kind"] in ("ethernet", "wifi") else []))
        if rc:
            write(f"{name}: {(err or out).strip()}\n")
        else:
            want.add(name)
    deadline = time.monotonic() + WAIT_SECONDS
    while want and time.monotonic() < deadline:
        time.sleep(1)
        rc, out, _x = _nmcli("-t", "-e", "no", "-f", "DEVICE,STATE", "connection", "show", "--active")
        states = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
        for name in sorted(n for n in want if states.get(n) == "activated"):
            want.discard(name)
            write(f"{name}: up\n")
    for name in sorted(want):
        write(f"{name}: not up yet (no cable, or nothing answered)\n")


# --- DNS ---

def writes_dns() -> bool:
    """Whether /etc/resolv.conf is NetworkManager's own."""
    if "/NetworkManager/" in os.path.realpath("/etc/resolv.conf"):
        return True
    try:
        with open("/etc/resolv.conf") as f:
            return "Generated by NetworkManager" in f.readline()
    except OSError:
        return False


def apply_dns(servers, search, write) -> int:
    """Servers and search domains for every connection, in a file of
    ThothNAS's own; none means those from DHCP and the profiles."""
    if servers or search:
        text = "# Written by ThothNAS\n[global-dns]\n" + (f"searches={','.join(search)}\n" if search else "") + \
            (f"\n[global-dns-domain-*]\nservers={','.join(servers)}\n" if servers else "")
        if not svc.write_file(DNS_DROPIN, text, makedirs=True):
            return 0
    elif os.path.exists(DNS_DROPIN):
        os.remove(DNS_DROPIN)
    else:
        return 0
    rc, out, err = _nmcli("general", "reload")
    if rc:
        write((err or out).strip() + "\n")
    return rc
