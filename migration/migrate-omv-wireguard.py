#!/usr/bin/env python3
#
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
"""One-off move of openmediavault-wireguard's setup to ThothNAS (not part of ThothNAS).

Reads OMV's config.xml and adds to ThothNAS's database:

1. Tunnels, with the same private key, port and addresses (10.192.<n>.254/24),
   so phones and laptops keep their configs and QR codes. OMV's NAT rule
   ("iptables" on the tunnel) becomes the tunnel's PostUp/PostDown.
2. Clients, with their keys, preshared keys, addresses and the AllowedIPs OMV
   gave them. Disabled clients are left out (OMV kept them out of the tunnel).
3. Custom configs that are a connection to one other WireGuard server become
   connections (Network › WireGuard › Connections). Others are only reported.

The interfaces get new names (wgnet1 -> wg1, wgnet_x -> wg_x): removing OMV's
plugin deletes every /etc/wireguard/wgnet*.conf, ThothNAS's too if they kept
OMV's names.

When OMV's tunnels run on this machine, each is stopped, its files moved aside
and ThothNAS's started in its place; if ThothNAS's doesn't start, OMV's is put
back. Run it from a console or the LAN, not through the VPN being moved, and
use --dry-run first. Every file it changes or moves goes to
/root/omv-wireguard-migration-<time>/ first.

config.xml can come from another machine (--omv-config): the tunnels are then
added and started here, and the router's port forward has to point here.
"""

import argparse
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

WG_DIR = "/etc/wireguard"
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.=+-]{1,15}$")
HOST_RE = re.compile(r"^(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]{1,253})$")
FORWARD_CONF = "/etc/sysctl.d/90-wireguard-forward.conf"

args = None
backup_dir = None
notes = []


def say(msg=""):
    print(msg, flush=True)


def change(msg):
    """Report a change; True if it should be made (not a dry run)."""
    say("  " + ("[dry run] would " if args.dry_run else "") + msg)
    return not args.dry_run


def note(msg):
    say("  NOTE: " + msg)
    notes.append(msg)


def keep_copy(path):
    if args.dry_run or not os.path.exists(path):
        return
    dest = os.path.join(backup_dir, path.lstrip("/").replace("/", "__"))
    if not os.path.exists(dest):
        shutil.copy2(path, dest)


def move_aside(path):
    """Move a file into the backup folder; returns where it went, or None."""
    if not os.path.exists(path):
        return None
    dest = os.path.join(backup_dir, path.lstrip("/").replace("/", "__"))
    shutil.move(path, dest)
    return dest


def truthy(v):
    return (v or "").strip().lower() in ("1", "true", "yes", "y", "on")


def num(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def run(*cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    return r.returncode, (r.stdout + r.stderr).strip()


def thothnas(code, *extra):
    """Run code inside ThothNAS (its modules on the path)."""
    return subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); " + code,
                           args.thothnas_dir, *extra], cwd=args.thothnas_dir, capture_output=True, text=True)


def rows(root, xpath):
    return [{c.tag: (c.text or "") for c in el} for el in root.findall(xpath)]


def nets(text):
    """OMV's comma-separated networks, normalized; (list, the ones that didn't parse)."""
    good, bad = [], []
    for x in re.split(r"[,\s]+", (text or "").strip()):
        if not x:
            continue
        try:
            good.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            bad.append(x)
    return good, bad


def addrs(text):
    """Comma-separated IP addresses; (list, the ones that aren't addresses)."""
    good, bad = [], []
    for x in re.split(r"[,\s]+", (text or "").strip()):
        if not x:
            continue
        try:
            good.append(str(ipaddress.ip_address(x)))
        except ValueError:
            bad.append(x)
    return good, bad


def free_iface(want, taken):
    """want, or want with a number after it, not used by ThothNAS yet."""
    if want not in taken:
        return want
    base = re.sub(r"\d+$", "", want)
    for i in range(1, 1000):
        cand = f"{base}{i}"[:15]
        if cand not in taken:
            return cand
    return None


# --- 1. tunnels ---------------------------------------------------------------

def import_tunnels(root, conn):
    """Returns {tunnelnum: {"id", "iface", "omv_unit", "new", "enabled", "name"}}."""
    say("== Tunnels")
    have = {r["public_key"]: dict(r) for r in conn.execute("SELECT * FROM wg_tunnels")}
    names = {r["name"] for r in have.values()}
    ports = {int(r["listen_port"] or 0): r["name"] for r in have.values()}
    taken = {r[0] for r in conn.execute("SELECT interface FROM wg_tunnels UNION SELECT interface FROM wg_remotes")}
    used_nets = [(ipaddress.ip_interface(a).network, r["name"]) for r in have.values()
                 for a in re.split(r"[,\s]+", r["address"] or "") if a and "/" in a]
    out = {}
    for t in rows(root, ".//services/wireguard/tunnels/tunnel"):
        n = num(t.get("tunnelnum"))
        name = (t.get("tunnelname") or f"wgnet{n}").strip()
        priv, pub = (t.get("privatekeyserver") or "").strip(), (t.get("publickeyserver") or "").strip()
        omv_unit = f"wg-quick@wgnet{n}"
        if not 1 <= n <= 255:
            note(f"tunnel {name}: number {t.get('tunnelnum')!r} isn't one OMV makes; skipped")
            continue
        if not KEY_RE.fullmatch(priv) or not KEY_RE.fullmatch(pub):
            note(f"tunnel {name}: its keys aren't valid WireGuard keys; skipped")
            continue
        if pub in have:
            r = have[pub]
            say(f"  {name}: already in ThothNAS as {r['name']} ({r['interface']})")
            out[n] = {"id": r["id"], "iface": r["interface"], "omv_unit": omv_unit, "new": False,
                      "enabled": bool(r["enabled"]), "name": r["name"]}
            continue
        if name in names or not name.isprintable() or len(name) > 64:
            note(f"tunnel {name}: ThothNAS already has a tunnel of that name, or the name can't be used; skipped")
            continue
        port = num(t.get("port"), 51820)
        if port in ports:
            note(f"tunnel {name}: port {port} is already used by ThothNAS's tunnel {ports[port]}; skipped")
            continue
        net = ipaddress.ip_network(f"10.192.{n}.0/24")
        clash = [nm for un, nm in used_nets if un.version == 4 and un.overlaps(net)]
        if clash:
            note(f"tunnel {name}: {net} overlaps ThothNAS's tunnel {clash[0]}; skipped")
            continue
        iface = free_iface(f"wg{n}", taken)
        if not iface:
            note(f"tunnel {name}: no free interface name; skipped")
            continue
        mtu = num(t.get("mtu"))
        if mtu and not 1280 <= mtu <= 9000:
            note(f"tunnel {name}: MTU {mtu} is outside 1280-9000; using WireGuard's default")
            mtu = 0
        post_up = post_down = ""
        if truthy(t.get("iptables")):
            nic = args.nic or (t.get("nic") or "").strip()
            if not re.fullmatch(r"[a-zA-Z0-9_.@:-]{1,15}", nic or ""):
                note(f"tunnel {name}: its network interface {nic!r} can't be used, so no NAT rule; "
                     "add PostUp/PostDown on the WireGuard page (or rerun with --nic)")
            else:
                if not os.path.exists(f"/sys/class/net/{nic}"):
                    note(f"tunnel {name}: this machine has no interface {nic}, which the NAT rule sends "
                         "traffic out of; rerun with --nic, or change PostUp/PostDown on the WireGuard page")
                post_up = ("iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; "
                           f"iptables -t nat -A POSTROUTING -o {nic} -j MASQUERADE")
                post_down = ("iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; "
                             f"iptables -t nat -D POSTROUTING -o {nic} -j MASQUERADE")
        if num(t.get("persistent")):
            note(f"tunnel {name}: OMV sent keepalives to clients every {num(t.get('persistent'))}s; ThothNAS's "
                 "tunnels don't (the clients send their own, which is what keeps them reachable)")
        enabled = truthy(t.get("enable"))
        v = {"name": name, "interface": iface, "private_key": priv, "public_key": pub, "listen_port": port,
             "address": f"10.192.{n}.254/24", "dns": "", "mtu": mtu or None,
             "post_up": post_up, "post_down": post_down, "enabled": int(enabled)}
        desc = (f"add tunnel {name}: {iface} (was wgnet{n}), port {port}, {v['address']}"
                f"{', NAT out of ' + (args.nic or t.get('nic', '')) if post_up else ''}"
                f"{', MTU ' + str(mtu) if mtu else ''}{'' if enabled else ' (disabled)'}")
        rid = f"<new {name}>"
        if change(desc):
            rid = conn.execute(f"INSERT INTO wg_tunnels ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                               tuple(v.values())).lastrowid
        out[n] = {"id": rid, "iface": iface, "omv_unit": omv_unit, "new": True, "enabled": enabled,
                  "name": name, "nat": bool(post_up), "endpoint": (t.get("endpoint") or "").strip(), "port": port,
                  "local": (t.get("localserver") or "").strip()}
        names.add(name)
        ports[port] = name
        taken.add(iface)
        used_nets.append((net, name))
    # endpoint, port and local IP are needed by the clients, also of tunnels already there
    for t in rows(root, ".//services/wireguard/tunnels/tunnel"):
        n = num(t.get("tunnelnum"))
        if n in out:
            out[n].setdefault("endpoint", (t.get("endpoint") or "").strip())
            out[n].setdefault("port", num(t.get("port"), 51820))
            out[n].setdefault("local", (t.get("localserver") or "").strip())
    return out


# --- 2. clients ---------------------------------------------------------------

def client_allowed(c, t):
    """The AllowedIPs OMV put in the client's config."""
    if not truthy(c.get("restrict")):
        return ["0.0.0.0/0"], []
    want, bad = [], []
    if truthy(c.get("vpn")):
        want.append(f"10.192.{num(c.get('tunnelnum'))}.0/24")
    if truthy(c.get("localip")) and t["local"]:
        g, b = nets(t["local"])
        want += g
        bad += b
    g, b = nets(c.get("subnets"))
    want += g
    bad += b
    return (list(dict.fromkeys(want)) or ["0.0.0.0/0"]), bad


def import_clients(root, conn, tunnels):
    say("== Clients")
    have = {(r["tunnel_id"], r["public_key"]) for r in conn.execute("SELECT tunnel_id, public_key FROM wg_clients")}
    addresses = {(r["tunnel_id"], r["address"]) for r in conn.execute("SELECT tunnel_id, address FROM wg_clients")}
    moved = {}    # tunnelnum -> [clientnum] whose OMV files go
    for c in rows(root, ".//services/wireguard/clients/client"):
        name = (c.get("clientname") or "").strip() or f"client{c.get('clientnum')}"
        tn, cn = num(c.get("tunnelnum")), num(c.get("clientnum"))
        t = tunnels.get(tn)
        if not t:
            note(f"client {name}: its tunnel (wgnet{tn}) wasn't copied; skipped")
            continue
        moved.setdefault(tn, []).append(cn)
        if not truthy(c.get("enable")):
            note(f"client {name}: disabled in OMV, so it couldn't connect; left out (add it again to use it)")
            continue
        priv, pub = (c.get("privatekeyclient") or "").strip(), (c.get("publickeyclient") or "").strip()
        psk = (c.get("presharedkeyclient") or "").strip()
        if not KEY_RE.fullmatch(pub) or (priv and not KEY_RE.fullmatch(priv)) or (psk and not KEY_RE.fullmatch(psk)):
            note(f"client {name}: its keys aren't valid WireGuard keys; skipped")
            continue
        if (t["id"], pub) in have:
            say(f"  {name}: already in ThothNAS")
            continue
        if not 1 <= cn <= 253:
            note(f"client {name}: number {c.get('clientnum')!r} isn't one OMV makes; skipped")
            continue
        address = f"10.192.{tn}.{cn}"
        if (t["id"], address) in addresses:
            note(f"client {name}: {address} is already used by another client of {t['name']}; skipped")
            continue
        if not name.isprintable() or len(name) > 64:
            name = f"client{cn}"
        dns_text = (c.get("dns") or "").strip()
        dns, bad_dns = ([], []) if dns_text.lower() == "disable" else addrs(dns_text)
        if bad_dns:
            note(f"client {name}: DNS {', '.join(bad_dns)} left out (ThothNAS takes addresses only); "
                 "the client's own config still has it")
        allowed, bad = client_allowed(c, t)
        if bad:
            note(f"client {name}: {', '.join(bad)} in its networks couldn't be read and was left out")
        endpoint = ""
        if t["endpoint"]:
            if HOST_RE.fullmatch(t["endpoint"]):
                endpoint = f"{t['endpoint']}:{t['port']}"
            else:
                note(f"tunnel {t['name']}: its endpoint {t['endpoint']!r} can't be used; set it on each client")
        keep = num(c.get("persistent"))
        v = {"name": name, "tunnel_id": t["id"], "private_key": priv, "public_key": pub, "preshared_key": psk,
             "address": address, "dns": ", ".join(dns), "allowed_ips": ", ".join(allowed),
             "endpoint": endpoint, "keepalive": keep}
        desc = (f"add client {name} to {t['name']}: {address}, AllowedIPs {v['allowed_ips']}"
                f"{', DNS ' + v['dns'] if dns else ''}{', keepalive ' + str(keep) if keep else ''}")
        if change(desc) and not isinstance(t["id"], str):
            conn.execute(f"INSERT INTO wg_clients ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                         tuple(v.values()))
        if not priv:
            note(f"client {name}: OMV had no private key for it, so ThothNAS can't show its config or QR code "
                 "(the device's own config keeps working)")
        have.add((t["id"], pub))
        addresses.add((t["id"], address))
    return moved


# --- 3. custom configs --------------------------------------------------------

PARSE = """
import json
from modules import wireguard as w
try:
    f, n = w._parse_conf(sys.stdin.read())
    print(json.dumps({"fields": f, "notes": n}))
except ValueError as e:
    print(json.dumps({"error": str(e)}))
"""


def parse_custom(text):
    r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); " + PARSE,
                        args.thothnas_dir], cwd=args.thothnas_dir, input=text, capture_output=True, text=True)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": (r.stderr.strip().splitlines() or ["ThothNAS couldn't read it"])[-1]}


def import_customs(root, conn):
    """Returns [{"id", "iface", "omv_unit", "new", "enabled", "name"}]."""
    say("== Custom configs")
    have = {(r["peer_public_key"], r["endpoint"]): dict(r) for r in conn.execute("SELECT * FROM wg_remotes")}
    names = {r["name"] for r in have.values()}
    taken = {r[0] for r in conn.execute("SELECT interface FROM wg_tunnels UNION SELECT interface FROM wg_remotes")}
    full = any(r["mode"] == "all" and r["enabled"] for r in have.values())
    out = []
    for cc in rows(root, ".//services/wireguard/customs/custom"):
        name = (cc.get("name") or "").strip()
        omv_unit = f"wg-quick@wgnet_{name}"
        parsed = parse_custom(cc.get("customcfg") or "")
        if parsed.get("error"):
            note(f"custom config {name}: not a connection to one server ({parsed['error']}); not copied. "
                 "Its text is in OMV's config.xml")
            continue
        f = parsed["fields"]
        key = (f["peer_public_key"].strip(), f["endpoint"].strip())
        if key in have:
            r = have[key]
            say(f"  {name}: already in ThothNAS as {r['name']} ({r['interface']})")
            out.append({"id": r["id"], "iface": r["interface"], "omv_unit": omv_unit, "new": False,
                        "enabled": bool(r["enabled"]), "name": r["name"]})
            continue
        if name in names or not name or not name.isprintable() or len(name) > 64:
            note(f"custom config {name}: ThothNAS already has a connection of that name; skipped")
            continue
        problems = []
        if not KEY_RE.fullmatch(f["private_key"].strip()):
            problems.append("no valid private key")
        if not KEY_RE.fullmatch(key[0]) or (f["preshared_key"] and not KEY_RE.fullmatch(f["preshared_key"].strip())):
            problems.append("the server's key isn't valid")
        if not re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]{1,253}):\d{1,5}", key[1]):
            problems.append("no server address (Endpoint)")
        try:
            address = ", ".join(str(ipaddress.ip_interface(x)) for x in re.split(r"[,\s]+", f["address"].strip()) if x)
            allowed = ", ".join(n for n in (f["allowed_ips"] or "").split(", ") if n)
            if allowed:
                ipaddress.ip_network(allowed.split(", ")[0], strict=False)
        except ValueError:
            address, allowed = "", ""
            problems.append("addresses that can't be read")
        if not address:
            problems.append("no Address")
        if f["mode"] == "networks" and not allowed:
            problems.append("no AllowedIPs")
        if problems:
            note(f"custom config {name}: {', '.join(problems)}; not copied, add it on the WireGuard page")
            continue
        iface = free_iface(f"wg_{name}"[:15] if IFACE_RE.fullmatch(f"wg_{name}"[:15]) else "wgc", taken)
        enabled = truthy(cc.get("enable"))
        if f["mode"] == "all" and enabled and full:
            note(f"custom config {name}: sends all traffic, and so does another connection; added turned off")
            enabled = False
        full = full or (f["mode"] == "all" and enabled)
        mtu = num(f["mtu"]) or None
        v = {"name": name, "interface": iface, "private_key": f["private_key"].strip(), "public_key": "",
             "address": address, "dns": f["dns"], "mtu": mtu if mtu and 1280 <= mtu <= 9000 else None,
             "peer_public_key": key[0], "preshared_key": f["preshared_key"].strip(), "endpoint": key[1],
             "allowed_ips": allowed if f["mode"] == "networks" else "",
             "keepalive": num(f["keepalive"], 25), "mode": f["mode"], "killswitch": 0, "enabled": int(enabled)}
        try:
            v["public_key"] = subprocess.run(["wg", "pubkey"], input=v["private_key"], capture_output=True,
                                             text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
        if not v["public_key"]:
            note(f"custom config {name}: couldn't work out its public key (is wireguard-tools installed?); "
                 "it still connects, the page just doesn't show it")
        for n in parsed["notes"]:
            note(f"custom config {name}: {n}")
        desc = (f"add connection {name}: {iface} (was wgnet_{name}), {key[1]}, "
                f"{'all traffic' if f['mode'] == 'all' else v['allowed_ips']}{'' if enabled else ' (turned off)'}")
        rid = f"<new {name}>"
        if change(desc):
            rid = conn.execute(f"INSERT INTO wg_remotes ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                               tuple(v.values())).lastrowid
        out.append({"id": rid, "iface": iface, "omv_unit": omv_unit, "new": True, "enabled": enabled, "name": name})
        names.add(name)
        taken.add(iface)
        have[key] = {"name": name, "interface": iface}
    return out


# --- 4. taking over from OMV --------------------------------------------------

APPLY = """
import json
from modules import wireguard as w
from restore import result_rc
kind, rid = sys.argv[2], int(sys.argv[3])
buf = []
table = "wg_tunnels" if kind == "tunnel" else "wg_remotes"
with w.get_db() as conn:
    t = conn.execute(f"SELECT interface, enabled FROM {table} WHERE id = ?", (rid,)).fetchone()
if not t:
    print("not in ThothNAS's database (is --db the one ThothNAS uses?)")
    sys.exit(1)
if kind == "tunnel":
    rc = result_rc(w.write_tunnel(rid), buf.append)
else:
    rc, o = w.write_remote(rid, reconnect=False)
    buf.append(o)
if not rc and t["enabled"]:
    rc, o = w._start(t["interface"], restart=True)
    buf.append(o)
print("".join(buf).strip())
sys.exit(1 if rc else 0)
"""


def omv_unit_here(unit):
    """True if OMV's tunnel is set up on this machine (running, at boot, or its file)."""
    iface = unit.split("@", 1)[1]
    return (os.path.exists(f"{WG_DIR}/{iface}.conf") or run("systemctl", "is-active", "--quiet", unit)[0] == 0
            or run("systemctl", "is-enabled", "--quiet", unit)[0] == 0)


def take_over(kind, item, extra_files):
    """Stop OMV's unit, start ThothNAS's; put OMV's back if ThothNAS's fails."""
    unit = item["omv_unit"]
    omv_conf = f"{WG_DIR}/{unit.split('@', 1)[1]}.conf"
    here = omv_unit_here(unit)
    if args.dry_run:
        if here:
            say(f"  [dry run] would stop {unit}, move {omv_conf} aside and start {item['iface']}")
        else:
            say(f"  [dry run] would write {item['iface']}" + (" and start it" if item["enabled"] else ""))
        return
    was_active = here and run("systemctl", "is-active", "--quiet", unit)[0] == 0
    moved = []
    if here:
        run("systemctl", "disable", "--now", unit)
        for p in [omv_conf, *extra_files]:
            dest = move_aside(p)
            if dest:
                moved.append((p, dest))
        say(f"  stopped {unit} and moved its files to {backup_dir}")
    r = thothnas(APPLY, kind, str(item["id"]))
    if r.returncode == 0:
        say(f"  {item['name']}: {item['iface']} written" + (" and started" if item["enabled"] else ""))
        return
    say(f"  {item['name']}: ThothNAS's {item['iface']} didn't come up:\n"
        + "\n".join("    " + l for l in (r.stdout + r.stderr).strip().splitlines()[-15:]))
    if was_active:
        thothnas("from modules import wireguard as w; w._stop(sys.argv[2])", item["iface"])
        for p, dest in moved:
            shutil.copy2(dest, p)
        rc, out = run("systemctl", "enable", "--now", unit)
        note(f"{item['name']}: ThothNAS's tunnel failed, so OMV's {unit} was started again"
             + ("" if rc == 0 else f", but that failed too: {out}"))
    else:
        note(f"{item['name']}: ThothNAS's {item['iface']} didn't start; see above")


def forwarding(tunnels):
    """OMV's plugin turned on IPv4 forwarding for its NAT rule; a fresh machine has it off."""
    if not any(t["new"] and t["enabled"] for t in tunnels.values()):
        return
    try:
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            on = f.read().strip() == "1"
    except OSError:
        on = True
    if on:
        return
    if change(f"turn on IPv4 forwarding ({FORWARD_CONF}) so clients reach the network through the tunnel"):
        with open(FORWARD_CONF, "w") as f:
            f.write("# Written by the WireGuard migration: clients reach the LAN through the tunnels\n"
                    "net.ipv4.ip_forward = 1\n")
        run("sysctl", "-p", FORWARD_CONF)


# --- main ---------------------------------------------------------------------

def main():
    global args, backup_dir
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    ap.add_argument("--no-start", action="store_true",
                    help="only add to ThothNAS's database; leave OMV's tunnels running and start nothing")
    ap.add_argument("--skip-customs", action="store_true", help="leave the custom configs alone")
    ap.add_argument("--nic", help="network interface the NAT rule sends traffic out of (default: OMV's)")
    ap.add_argument("--omv-config", default="/etc/openmediavault/config.xml")
    ap.add_argument("--thothnas-dir", default="/opt/thothnas")
    ap.add_argument("--db", default="/etc/thothnas.db")
    ap.add_argument("--backup-dir", default=f"/root/omv-wireguard-migration-{time.strftime('%Y%m%d-%H%M%S')}",
                    help="where copies of changed and moved files go")
    args = ap.parse_args()
    backup_dir = args.backup_dir
    if os.geteuid() != 0:
        say("Note: not running as root.")
    if not os.path.exists(args.omv_config):
        sys.exit(f"No OMV config at {args.omv_config}")
    root = ET.parse(args.omv_config).getroot()
    if root.find(".//services/wireguard") is None:
        sys.exit("OMV's config has no wireguard section")
    if not args.dry_run:
        os.makedirs(backup_dir, mode=0o700, exist_ok=True)
        os.chmod(backup_dir, 0o700)    # the moved files hold private keys
        say(f"Copies of changed files go to {backup_dir}")
        keep_copy(args.db)

    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    try:
        tunnels = import_tunnels(root, conn)
        clients = import_clients(root, conn, tunnels)
        customs = [] if args.skip_customs else import_customs(root, conn)
        conn.commit()
    finally:
        conn.close()

    say("== Starting")
    r = thothnas("import modules.wireguard; from features import is_installed; "
                 "sys.exit(0 if is_installed('wireguard') else 3)")
    if args.no_start:
        say("  --no-start: nothing started; OMV's tunnels are left as they are")
    elif r.returncode == 3:
        note("ThothNAS's WireGuard feature isn't installed. Install it on the Features page, then run this "
             "again: it finds the tunnels already added and takes over from OMV's")
    elif r.returncode != 0:
        note("couldn't load ThothNAS's WireGuard module, so nothing was started:\n"
             + (r.stderr.strip().splitlines() or ["?"])[-1])
    else:
        if any(t.get("nat") for t in tunnels.values()) and not shutil.which("iptables"):
            note("iptables isn't installed, which the NAT rules need (apt install iptables); "
                 "the tunnels start, but clients reach only this machine")
        forwarding(tunnels)
        for n, t in sorted(tunnels.items()):
            files = [f"{WG_DIR}/wgnet_client{cn}.conf" for cn in clients.get(n, [])]
            take_over("tunnel", t, files)
        for c in customs:
            take_over("remote", c, [])
        if not args.dry_run:
            say("  OMV's client config files went with their tunnel; the devices keep theirs")

    say("\n== Afterwards")
    say("  - Clients connect as before, to the same port and keys. If this isn't the machine OMV ran on,")
    say("    point the router's port forward (and the endpoint's DNS name) here.")
    say("  - Don't save anything on OMV's WireGuard pages any more; uninstalling its plugin deletes")
    say("    only the wgnet*.conf files, which ThothNAS doesn't use.")
    if notes:
        say("\n== To check")
        for n in notes:
            say("  - " + n)
    say("Dry run: nothing changed." if args.dry_run else "Done.")


if __name__ == "__main__":
    main()
