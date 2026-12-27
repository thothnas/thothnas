#!/usr/bin/env python3
"""WireGuard VPN module"""

import subprocess
import os
import re
import json
import base64
import ipaddress
import logging
from flask import Blueprint, render_template, request, jsonify, send_file
import io

from auth import login_required
from db import get_db
from modules import svc
from ansible_runner import run_playbook
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _, ngettext
from restore import register_apply, result_rc

logger = logging.getLogger(__name__)
wireguard_bp = Blueprint("wireguard", __name__)


def _wireguard_in_use() -> str:
    try:
        r = subprocess.run(["wg", "show", "interfaces"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    ifaces = r.stdout.split() if r.returncode == 0 else []
    return ngettext("tunnel %(names)s is up; bring it down first", "tunnels are up (%(names)s); bring them down first",
                    len(ifaces), names=', '.join(ifaces)) if ifaces else ""


def _tunnel_units() -> list:
    with get_db() as conn:
        rows = conn.execute("SELECT interface FROM wg_tunnels UNION SELECT interface FROM wg_remotes").fetchall()
    return [f"wg-quick@{r['interface']}" for r in rows if r["interface"]]


FEATURE = register(Feature(
    id="wireguard", name="WireGuard", section=N_("Network"), icon="fa fa-shield-halved",
    description=N_("VPN tunnels, with QR codes for phone clients, and connections to other WireGuard servers."),
    packages=["wireguard-tools", "qrencode", "nftables"],
    post_install="wireguard/apparmor.yml",
    post_uninstall="wireguard/apparmor_remove.yml",
    in_use=_wireguard_in_use,
    daemons=_tunnel_units,
))
guard_blueprint(wireguard_bp, "wireguard")

WG_DIR = "/etc/wireguard"
CLIENT_HELPER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "tn-wg-client")
# The routing table and firewall mark of an all-traffic connection. Pinned so
# server tunnels can carry the same mark: their replies to phones then skip
# the client tunnel instead of disappearing into it.
FWMARK = 51820
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.=+-]{1,15}$")
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")
ENDPOINT_RE = re.compile(r"^(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]{1,253}):\d{1,5}$")


def _iface_taken(iface, table, row_id) -> bool:
    """WireGuard interface names are shared between server tunnels and connections."""
    with get_db() as conn:
        return any(conn.execute(f"SELECT 1 FROM {t} WHERE interface = ? AND id != ?",
                                (iface, row_id if t == table and row_id else 0)).fetchone()
                   for t in ("wg_tunnels", "wg_remotes"))


def _check_iface(iface, table, row_id=None):
    if not IFACE_RE.fullmatch(iface or ""):
        return _("Interface names are 1-15 letters, digits or _.=+-")
    if _iface_taken(iface, table, row_id):
        return f"{iface} is already used by another tunnel or connection"
    return None


def _wg_genkey() -> tuple[str, str]:
    """Generate a WireGuard private/public key pair."""
    try:
        priv = subprocess.check_output(["wg", "genkey"], text=True).strip()
        pub = subprocess.check_output(["wg", "pubkey"], input=priv, text=True).strip()
        return priv, pub
    except Exception as e:
        logger.error(f"wg genkey failed: {e}")
        return "", ""


def _key_pair(priv) -> tuple[str, str, str]:
    """(private, public, error): the pasted private key, so keys from an old
    server keep working, or a new pair when none was given."""
    priv = (priv or "").strip()
    if not priv:
        priv, pub = _wg_genkey()
        return priv, pub, "" if priv else "Failed to generate keys"
    if not KEY_RE.fullmatch(priv):
        return "", "", "The private key isn't a valid WireGuard key"
    try:
        return priv, subprocess.check_output(["wg", "pubkey"], input=priv, text=True).strip(), ""
    except (OSError, subprocess.CalledProcessError):
        return "", "", "Couldn't work out the public key"


def _wg_genpsk() -> str:
    try:
        return subprocess.check_output(["wg", "genpsk"], text=True).strip()
    except Exception as e:
        logger.error(f"wg genpsk failed: {e}")
        return ""


def _host_routes(address) -> str:
    """A client's addresses as the server's AllowedIPs: /32 or /128 each."""
    out = []
    for x in re.split(r"[,\s]+", (address or "").strip()):
        if x:
            try:
                ip = ipaddress.ip_interface(x).ip
                out.append(f"{ip}/{ip.max_prefixlen}")
            except ValueError:
                out.append(x)
    return ", ".join(out)


def _build_server_config(tunnel: dict, clients: list) -> str:
    """Build WireGuard server config file content. The tunnel's DNS is for
    its clients only: on the server wg-quick would hand it to resolvconf."""
    lines = [
        "[Interface]",
        f"Address = {tunnel['address']}",
        f"ListenPort = {tunnel['listen_port']}",
        f"PrivateKey = {tunnel['private_key']}",
        f"FwMark = {FWMARK}",
    ]
    if tunnel.get("mtu"):
        lines.append(f"MTU = {tunnel['mtu']}")
    if tunnel.get("post_up"):
        lines.append(f"PostUp = {tunnel['post_up']}")
    if tunnel.get("post_down"):
        lines.append(f"PostDown = {tunnel['post_down']}")
    lines.append("")

    for client in clients:
        lines.append("[Peer]")
        lines.append(f"# {client['name']}")
        lines.append(f"PublicKey = {client['public_key']}")
        if client.get("preshared_key"):
            lines.append(f"PresharedKey = {client['preshared_key']}")
        lines.append(f"AllowedIPs = {_host_routes(client['address'])}")
        lines.append("")

    return "\n".join(lines)


def _build_client_config(tunnel: dict, client: dict) -> str:
    """Build WireGuard client config file content."""
    lines = [
        "[Interface]",
        f"PrivateKey = {client['private_key']}",
        f"Address = {client['address']}",
    ]
    if client.get("dns"):
        lines.append(f"DNS = {client['dns']}")
    elif tunnel.get("dns"):
        lines.append(f"DNS = {tunnel['dns']}")
    lines.append("")
    lines.append("[Peer]")
    lines.append(f"PublicKey = {tunnel['public_key']}")
    if client.get("preshared_key"):
        lines.append(f"PresharedKey = {client['preshared_key']}")
    if client.get("endpoint"):
        lines.append(f"Endpoint = {client['endpoint']}")
    lines.append(f"AllowedIPs = {client.get('allowed_ips', '0.0.0.0/0, ::/0')}")
    if client.get("keepalive"):
        lines.append(f"PersistentKeepalive = {client['keepalive']}")
    return "\n".join(lines)


def _num(d, key, lo, hi, default, label):
    """An optional number from a form; empty or 0 from a blank number field is the default."""
    v = d.get(key)
    if v in (None, "", 0, "0"):
        return default
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise ValueError(_("%(label)s is a number", label=_(label))) from None
    if not lo <= v <= hi:
        raise ValueError(_("%(label)s must be between %(low)s and %(high)s", label=_(label), low=lo, high=hi))
    return v


def _name(d, what):
    """A name for the form's row. It goes into config files as a comment,
    so one line of printable text."""
    name = str(d.get("name") or "").strip()
    if not name or len(name) > 64 or not name.isprintable():
        raise ValueError(_("Give it a name (up to 64 characters)"))
    return name


def _command(d, key, label):
    cmd = str(d.get(key) or "").strip()
    if cmd and not cmd.isprintable():
        raise ValueError(_("%(label)s is one line of commands", label=_(label)))
    return cmd


def _clean_tunnel(d, row_id=None):
    """Check a server tunnel from the form; returns (fields, error)."""
    try:
        t = {"name": _name(d, "tunnel"),
             "listen_port": _num(d, "listen_port", 1, 65535, 51820, N_("The listen port")),
             "mtu": _num(d, "mtu", 1280, 9000, None, N_("The MTU")),
             "post_up": _command(d, "post_up", "PostUp"), "post_down": _command(d, "post_down", "PostDown")}
        addrs = _ip_list(d.get("address"), "iface")
        t["dns"] = ", ".join(_ip_list(d.get("dns"), "addr"))
    except ValueError as e:
        return None, str(e)
    if err := _check_iface(d.get("interface"), "wg_tunnels", row_id):
        return None, err
    t["interface"] = d["interface"]
    if not addrs:
        return None, "The server's tunnel address is needed, such as 10.8.0.1/24"
    nets = [ipaddress.ip_interface(a) for a in addrs]
    if any(n.network.prefixlen == n.max_prefixlen for n in nets):
        return None, "Give the tunnel address with its network size, such as 10.8.0.1/24, so it has room for clients"
    if len({n.version for n in nets}) != len(nets):
        return None, "Give at most one IPv4 and one IPv6 tunnel address"
    t["address"] = ", ".join(addrs)
    with get_db() as conn:
        others = conn.execute("SELECT name, address, listen_port FROM wg_tunnels WHERE id != ?",
                              (row_id or 0,)).fetchall()
        clients = conn.execute("SELECT name, address FROM wg_clients WHERE tunnel_id = ?",
                               (row_id or 0,)).fetchall()
    for o in others:
        if int(o["listen_port"] or 0) == t["listen_port"]:
            return None, f"Port {t['listen_port']} is already used by the tunnel \"{o['name']}\""
        for x in _parsed(o["address"]):
            for n in nets:
                if n.version == x.version and n.network.overlaps(x.network):
                    return None, f"{n.network} overlaps the tunnel \"{o['name']}\" ({x.network})"
    for c in clients:
        for ip in _parsed(c["address"]):
            if not any(n.version == ip.version and ip.ip in n.network for n in nets):
                return None, f"The client \"{c['name']}\" ({ip.ip}) would be outside the tunnel's network"
    return t, None


def _parsed(address) -> list:
    """The ip_interfaces in a stored address list, skipping any that don't parse."""
    out = []
    for x in re.split(r"[,\s]+", address or ""):
        try:
            out.append(ipaddress.ip_interface(x))
        except ValueError:
            pass
    return out


def _clean_client(d, row_id=None, tunnel_id=None):
    """Check a client from the form; returns (fields, error). The tunnel
    can't change when editing, so tunnel_id is the stored one then."""
    try:
        c = {"name": _name(d, "client"),
             "keepalive": _num(d, "keepalive", 0, 65535, 25, N_("The keepalive")),
             "dns": ", ".join(_ip_list(d.get("dns"), "addr")),
             "allowed_ips": ", ".join(_ip_list(d.get("allowed_ips"), "net")) or "0.0.0.0/0, ::/0"}
        addrs = _ip_list(d.get("address"), "iface")
    except ValueError as e:
        return None, str(e)
    if d.get("keepalive") in (0, "0"):
        c["keepalive"] = 0
    c["endpoint"] = str(d.get("endpoint") or "").strip()
    if c["endpoint"] and (not ENDPOINT_RE.fullmatch(c["endpoint"])
                          or not 0 < int(c["endpoint"].rsplit(":", 1)[1]) < 65536):
        return None, "The endpoint should look like vpn.example.com:51820 (this NAS's address from the internet)"
    try:
        tunnel_id = int(tunnel_id if tunnel_id is not None else d.get("tunnel_id"))
    except (TypeError, ValueError):
        return None, "Choose the tunnel"
    with get_db() as conn:
        tunnel = conn.execute("SELECT address FROM wg_tunnels WHERE id = ?", (tunnel_id,)).fetchone()
        others = conn.execute("SELECT name, address FROM wg_clients WHERE tunnel_id = ? AND id != ?",
                              (tunnel_id, row_id or 0)).fetchall()
    if not tunnel:
        return None, "That tunnel doesn't exist"
    c["tunnel_id"] = tunnel_id
    if not addrs:
        return None, "The client's address in the tunnel is needed, such as 10.8.0.2"
    nets = _parsed(tunnel["address"])
    ips = []
    for a in addrs:
        ip = ipaddress.ip_interface(a)
        if ip.network.prefixlen not in (ip.max_prefixlen, *(n.network.prefixlen for n in nets)):
            return None, f"{a}: give the client one address, such as {ip.ip}"
        same = [n for n in nets if n.version == ip.version]
        if not same or ip.ip not in same[0].network:
            return None, f"{ip.ip} isn't in the tunnel's network ({', '.join(str(n.network) for n in nets)})"
        n = same[0]
        if ip.ip == n.ip:
            return None, f"{ip.ip} is the server's own address in the tunnel"
        if n.version == 4 and n.network.num_addresses > 2 and ip.ip in (n.network.network_address,
                                                                        n.network.broadcast_address):
            return None, f"{ip.ip} can't be used for a device in {n.network}"
        if ip.ip in ips:
            return None, f"{ip.ip} is listed twice"
        ips.append(ip.ip)
    if len({ip.version for ip in ips}) != len(ips):
        return None, "Give at most one IPv4 and one IPv6 address"
    for o in others:
        if any(x.ip in ips for x in _parsed(o["address"])):
            return None, f"That address is already used by the client \"{o['name']}\""
    c["address"] = ", ".join(map(str, ips))
    return c, None


@wireguard_bp.route("/")
@login_required
def index():
    with get_db() as conn:
        tunnels = conn.execute("SELECT * FROM wg_tunnels ORDER BY name").fetchall()
        clients = conn.execute(
            "SELECT c.*, t.name as tunnel_name FROM wg_clients c "
            "JOIN wg_tunnels t ON c.tunnel_id = t.id ORDER BY c.name"
        ).fetchall()
    return render_template(
        "wireguard/index.html",
        tunnels=[dict(t) for t in tunnels],
        clients=[dict(c) for c in clients],
    )


# --- Tunnels ---

@wireguard_bp.route("/api/tunnels")
@login_required
def list_tunnels():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM wg_tunnels ORDER BY name").fetchall()
    result = []
    for r in rows:
        d = dict(r)
        # Get live status
        status_out = subprocess.run(
            ["wg", "show", r["interface"]], capture_output=True, text=True
        )
        d["active"] = status_out.returncode == 0
        result.append(d)
    return jsonify(result)


@wireguard_bp.route("/api/tunnels", methods=["POST"])
@login_required
def create_tunnel():
    d = request.json or {}
    t, err = _clean_tunnel(d)
    if err:
        return jsonify({"error": err}), 400
    priv, pub, err = _key_pair(d.get("private_key"))
    if err:
        return jsonify({"error": err}), 400

    with get_db() as conn:
        conn.execute(
            "INSERT INTO wg_tunnels (name, interface, private_key, public_key, listen_port, "
            "address, dns, mtu, post_up, post_down, enabled) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (t["name"], t["interface"], priv, pub, t["listen_port"], t["address"],
             t["dns"], t["mtu"], t["post_up"], t["post_down"],
             1 if d.get("enabled", True) else 0)
        )
    return jsonify({"ok": True, "public_key": pub})


@wireguard_bp.route("/api/tunnels/<int:tunnel_id>", methods=["PUT"])
@login_required
def update_tunnel(tunnel_id):
    d = request.json or {}
    with get_db() as conn:
        old = conn.execute("SELECT interface FROM wg_tunnels WHERE id = ?", (tunnel_id,)).fetchone()
    if not old:
        return jsonify({"error": _("Not found")}), 404
    t, err = _clean_tunnel(d, tunnel_id)
    if err:
        return jsonify({"error": err}), 400
    if t["interface"] != old["interface"] and (err := _remove_tunnel(old["interface"])):
        return jsonify({"error": err}), 500
    with get_db() as conn:
        conn.execute(
            "UPDATE wg_tunnels SET name=?, interface=?, listen_port=?, address=?, dns=?, "
            "mtu=?, post_up=?, post_down=?, enabled=? WHERE id=?",
            (t["name"], t["interface"], t["listen_port"], t["address"], t["dns"], t["mtu"],
             t["post_up"], t["post_down"], 1 if d.get("enabled", True) else 0, tunnel_id)
        )
    return jsonify({"ok": True})


@wireguard_bp.route("/api/tunnels/<int:tunnel_id>", methods=["DELETE"])
@login_required
def delete_tunnel(tunnel_id):
    with get_db() as conn:
        t = conn.execute("SELECT interface FROM wg_tunnels WHERE id = ?", (tunnel_id,)).fetchone()
    if not t:
        return jsonify({"error": _("Not found")}), 404
    # Kept in the list if it's still up, or nothing here could stop it
    if err := _remove_tunnel(t["interface"]):
        return jsonify({"error": err}), 500
    with get_db() as conn:
        conn.execute("DELETE FROM wg_tunnels WHERE id = ?", (tunnel_id,))
    return jsonify({"ok": True})


@wireguard_bp.route("/api/tunnels/<int:tunnel_id>/apply", methods=["POST"])
@login_required
def apply_tunnel(tunnel_id):
    result = write_tunnel(tunnel_id)
    if result is None:
        return jsonify({"error": _("Not found")}), 404
    return jsonify(result)


def write_tunnel(tunnel_id):
    """Write a tunnel's config and set it to start at boot or not; None if
    there's no such tunnel."""
    with get_db() as conn:
        tunnel = conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (tunnel_id,)).fetchone()
        clients = conn.execute("SELECT * FROM wg_clients WHERE tunnel_id = ?", (tunnel_id,)).fetchall()
    if not tunnel:
        return None
    config = _build_server_config(dict(tunnel), [dict(c) for c in clients])
    return run_playbook("wireguard/apply_tunnel.yml", extra_vars={
        "tunnel": dict(tunnel),
        "config_content": config,
    })


@wireguard_bp.route("/api/tunnels/<int:tunnel_id>/command", methods=["POST"])
@login_required
def tunnel_command(tunnel_id):
    with get_db() as conn:
        tunnel = conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (tunnel_id,)).fetchone()
    if not tunnel:
        return jsonify({"error": _("Not found")}), 404
    cmd = (request.json or {}).get("command")
    if cmd not in ("up", "down"):
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    rc, out = (_start if cmd == "up" else _stop)(tunnel["interface"])
    return jsonify({"ok": rc == 0, "stdout": "" if rc else out, "stderr": out if rc else ""})


@wireguard_bp.route("/api/tunnels/<int:tunnel_id>/config")
@login_required
def get_tunnel_config(tunnel_id):
    with get_db() as conn:
        tunnel = conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (tunnel_id,)).fetchone()
        clients = conn.execute("SELECT * FROM wg_clients WHERE tunnel_id = ?", (tunnel_id,)).fetchall()
    if not tunnel:
        return jsonify({"error": _("Not found")}), 404
    config = _build_server_config(dict(tunnel), [dict(c) for c in clients])
    return jsonify({"config": config})


# --- Clients ---

@wireguard_bp.route("/api/clients")
@login_required
def list_clients():
    tunnel_id = request.args.get("tunnel_id", type=int)
    with get_db() as conn:
        if tunnel_id:
            rows = conn.execute(
                "SELECT c.*, t.name as tunnel_name FROM wg_clients c "
                "JOIN wg_tunnels t ON c.tunnel_id = t.id WHERE c.tunnel_id = ? ORDER BY c.name",
                (tunnel_id,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT c.*, t.name as tunnel_name FROM wg_clients c "
                "JOIN wg_tunnels t ON c.tunnel_id = t.id ORDER BY c.name"
            ).fetchall()
    return jsonify([dict(r) for r in rows])


@wireguard_bp.route("/api/clients", methods=["POST"])
@login_required
def create_client():
    d = request.json or {}
    c, err = _clean_client(d)
    if err:
        return jsonify({"error": err}), 400

    priv, pub, err = _key_pair(d.get("private_key"))
    if err:
        return jsonify({"error": err}), 400
    psk = (d.get("preshared_key") or "").strip()
    if psk and not KEY_RE.fullmatch(psk):
        return jsonify({"error": _("The preshared key isn't a valid WireGuard key")}), 400
    if not psk and d.get("use_psk", True):
        psk = _wg_genpsk()
        if not psk:
            return jsonify({"error": _("Couldn't make the preshared key")}), 500

    with get_db() as conn:
        conn.execute(
            "INSERT INTO wg_clients (name, tunnel_id, private_key, public_key, preshared_key, "
            "address, dns, allowed_ips, endpoint, keepalive) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (c["name"], c["tunnel_id"], priv, pub, psk,
             c["address"], c["dns"], c["allowed_ips"], c["endpoint"], c["keepalive"])
        )
    return jsonify({"ok": True, "public_key": pub})


@wireguard_bp.route("/api/clients/<int:client_id>", methods=["PUT"])
@login_required
def update_client(client_id):
    d = request.json or {}
    with get_db() as conn:
        old = conn.execute("SELECT tunnel_id FROM wg_clients WHERE id = ?", (client_id,)).fetchone()
    if not old:
        return jsonify({"error": _("Not found")}), 404
    c, err = _clean_client(d, client_id, old["tunnel_id"])
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "UPDATE wg_clients SET name=?, address=?, dns=?, allowed_ips=?, endpoint=?, keepalive=? WHERE id=?",
            (c["name"], c["address"], c["dns"], c["allowed_ips"], c["endpoint"], c["keepalive"], client_id)
        )
    return jsonify({"ok": True})


@wireguard_bp.route("/api/clients/<int:client_id>", methods=["DELETE"])
@login_required
def delete_client(client_id):
    """Its key stops working right away: people delete a client because the
    device was lost."""
    with get_db() as conn:
        c = conn.execute("SELECT c.public_key, t.interface FROM wg_clients c JOIN wg_tunnels t "
                         "ON t.id = c.tunnel_id WHERE c.id = ?", (client_id,)).fetchone()
    if not c:
        return jsonify({"error": _("Not found")}), 404
    if err := _drop_peer(c["interface"], c["public_key"]):
        return jsonify({"error": err}), 500
    with get_db() as conn:
        conn.execute("DELETE FROM wg_clients WHERE id = ?", (client_id,))
    return jsonify({"ok": True})


@wireguard_bp.route("/api/clients/<int:client_id>/config")
@login_required
def get_client_config(client_id):
    with get_db() as conn:
        client = conn.execute("SELECT * FROM wg_clients WHERE id = ?", (client_id,)).fetchone()
        if not client:
            return jsonify({"error": _("Not found")}), 404
        tunnel = conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (client["tunnel_id"],)).fetchone()
    config = _build_client_config(dict(tunnel), dict(client))
    return jsonify({"config": config})


@wireguard_bp.route("/api/clients/<int:client_id>/config/download")
@login_required
def download_client_config(client_id):
    with get_db() as conn:
        client = conn.execute("SELECT * FROM wg_clients WHERE id = ?", (client_id,)).fetchone()
        if not client:
            return jsonify({"error": _("Not found")}), 404
        tunnel = conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (client["tunnel_id"],)).fetchone()
    config = _build_client_config(dict(tunnel), dict(client))
    buf = io.BytesIO(config.encode())
    return send_file(buf, as_attachment=True,
                     download_name=f"{client['name']}.conf",
                     mimetype="text/plain")


@wireguard_bp.route("/api/clients/<int:client_id>/qrcode")
@login_required
def get_client_qrcode(client_id):
    with get_db() as conn:
        client = conn.execute("SELECT * FROM wg_clients WHERE id = ?", (client_id,)).fetchone()
        if not client:
            return jsonify({"error": _("Not found")}), 404
        tunnel = conn.execute("SELECT * FROM wg_tunnels WHERE id = ?", (client["tunnel_id"],)).fetchone()
    config = _build_client_config(dict(tunnel), dict(client))
    try:
        result = subprocess.run(
            ["qrencode", "-t", "PNG", "-o", "-"],
            input=config.encode(), capture_output=True, text=False, timeout=10
        )
        if result.returncode == 0:
            img_b64 = base64.b64encode(result.stdout).decode()
            return jsonify({"qrcode": f"data:image/png;base64,{img_b64}"})
        return jsonify({"error": _("qrencode failed")}), 500
    except FileNotFoundError:
        return jsonify({"error": _("qrencode not installed")}), 500

# --- Connections: this NAS as a client of another WireGuard server ---

# AllowedIPs that mean "everything" (some apps split 0/0 in two halves).
_EVERYTHING = {"0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}
# Imported lines that would run commands as root; a downloaded file doesn't get to.
_COMMAND_KEYS = {"preup", "postup", "predown", "postdown"}


def _ip_list(text, kind) -> list[str]:
    """Comma or space separated items, normalized. kind is "addr" (10.0.0.2),
    "iface" (10.0.0.2/32) or "net" (10.0.0.0/24). ValueError if one is wrong."""
    conv = {"addr": ipaddress.ip_address, "iface": ipaddress.ip_interface,
            "net": lambda x: ipaddress.ip_network(x, strict=False)}[kind]
    return [str(conv(x)) for x in re.split(r"[,\s]+", (text or "").strip()) if x]


def _parse_conf(text) -> tuple[dict, list]:
    """Read a .conf from a VPN provider or another WireGuard server into
    connection fields, plus notes about what was left out."""
    sections = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sections.append((line[1:-1].strip().lower(), {}))
            continue
        if "=" not in line or not sections:
            raise ValueError(_("This doesn't look like a WireGuard file: %(text)s", text=raw.strip()[:60]))
        k, v = (x.strip() for x in line.split("=", 1))
        d = sections[-1][1]
        k = k.lower()
        d[k] = f"{d[k]}, {v}" if k in d else v
    ifaces = [d for n, d in sections if n == "interface"]
    peers = [d for n, d in sections if n == "peer"]
    if len(ifaces) != 1 or not peers:
        raise ValueError(_("The file needs one [Interface] and a [Peer] section"))
    if len(peers) > 1:
        raise ValueError(_("The file has several [Peer] sections; a connection goes to one server"))
    i, p = ifaces[0], peers[0]
    notes = []
    dns, names = [], []
    for x in re.split(r"[,\s]+", i.get("dns", "")):
        if x:
            try:
                dns.append(str(ipaddress.ip_address(x)))
            except ValueError:
                names.append(x)
    if names:
        notes.append(f"Left out the DNS search domains ({', '.join(names)}).")
    if skipped := sorted(k for k in i if k in _COMMAND_KEYS):
        notes.append("Left out the commands in the file (" + ", ".join(skipped) + "); ThothNAS sets up "
                     "routing and DNS itself.")
    allowed = []
    for x in re.split(r"[,\s]+", p.get("allowedips", "").strip()):
        try:
            allowed.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            allowed.append(x)
    full = bool(_EVERYTHING & set(allowed))
    return {
        "private_key": i.get("privatekey", ""),
        "address": i.get("address", ""),
        "dns": ", ".join(dns),
        "mtu": i.get("mtu", ""),
        "peer_public_key": p.get("publickey", ""),
        "preshared_key": p.get("presharedkey", ""),
        "endpoint": p.get("endpoint", ""),
        "allowed_ips": "" if full else ", ".join(a for a in allowed if a),
        "keepalive": p.get("persistentkeepalive", "25"),
        "mode": "all" if full else "networks",
    }, notes


def _local_networks():
    """(interface, network) for the NAS's own addresses, WireGuard aside."""
    try:
        r = subprocess.run(["ip", "-j", "-d", "addr"], capture_output=True, text=True, timeout=10)
        links = json.loads(r.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    return [(l["ifname"], ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False))
            for l in links
            if l.get("ifname") != "lo" and (l.get("linkinfo") or {}).get("info_kind") != "wireguard"
            for a in l.get("addr_info", []) if a.get("scope") == "global"]


def _clean_remote(d, row_id=None, old=None):
    """Check a connection from the form; returns (fields, error)."""
    def num(key, lo, hi, default):
        v = d.get(key)
        if v in (None, ""):
            return default
        v = int(v)
        if not lo <= v <= hi:
            raise ValueError(_("%(label)s must be between %(low)s and %(high)s", label=key, low=lo, high=hi))
        return v

    name = (d.get("name") or "").strip()
    if not name or len(name) > 64 or not name.isprintable():
        return None, "Give the connection a name (up to 64 characters)"
    if err := _check_iface(d.get("interface"), "wg_remotes", row_id):
        return None, err
    mode = d.get("mode") or "networks"
    if mode not in ("networks", "all"):
        return None, "Unknown mode"
    try:
        r = {
            "name": name, "interface": d["interface"], "mode": mode,
            "address": ", ".join(_ip_list(d.get("address"), "iface")),
            "dns": ", ".join(_ip_list(d.get("dns"), "addr")),
            "mtu": num("mtu", 1280, 9000, None),
            "keepalive": num("keepalive", 0, 65535, 25),
            "allowed_ips": ", ".join(_ip_list(d.get("allowed_ips"), "net")) if mode == "networks" else "",
        }
    except ValueError as e:
        return None, str(e)
    if not r["address"]:
        return None, "The tunnel address is needed (the server's admin or VPN provider gives it to you)"
    for k, label in (("peer_public_key", "server's public key"), ("preshared_key", "preshared key")):
        r[k] = (d.get(k) or "").strip()
        if (r[k] or k == "peer_public_key") and not KEY_RE.fullmatch(r[k]):
            return None, f"The {label} isn't a valid WireGuard key"
    r["endpoint"] = (d.get("endpoint") or "").strip()
    if not ENDPOINT_RE.fullmatch(r["endpoint"]) or not 0 < int(r["endpoint"].rsplit(":", 1)[1]) < 65536:
        return None, "The server address should look like vpn.example.com:51820"

    if old and not (d.get("private_key") or "").strip():
        r["private_key"], r["public_key"] = old["private_key"], old["public_key"]
    else:
        r["private_key"], r["public_key"], err = _key_pair(d.get("private_key"))
        if err:
            return None, err

    r["enabled"] = 1 if d.get("enabled", True) else 0
    r["killswitch"] = 1 if mode == "all" and d.get("killswitch") else 0

    if mode == "networks":
        nets = [ipaddress.ip_network(n) for n in _ip_list(r["allowed_ips"], "net")]
        if not nets:
            return None, "List the networks to reach through the tunnel, or choose all internet traffic"
        if any(str(n) in _EVERYTHING for n in nets):
            return None, "That's all traffic: choose \"All internet traffic\" instead"
        for n in nets:
            for ifname, local in _local_networks():
                if ifname != r["interface"] and n.version == local.version and n.overlaps(local):
                    return None, (f"{n} overlaps this NAS's own network {local} on {ifname}; "
                                  "routing it into the tunnel would cut the NAS off from it")
    elif r["enabled"]:
        with get_db() as conn:
            other = conn.execute("SELECT name FROM wg_remotes WHERE mode = 'all' AND enabled = 1 AND id != ?",
                                 (row_id or 0,)).fetchone()
        if other:
            return None, (f"\"{other['name']}\" already sends all internet traffic through its tunnel. "
                          "Only one connection can; turn that one off first")
    return r, None


def _build_remote_config(r: dict) -> str:
    full = r["mode"] == "all"
    lines = ["[Interface]", f"PrivateKey = {r['private_key']}", f"Address = {r['address']}"]
    if r.get("mtu"):
        lines.append(f"MTU = {r['mtu']}")
    if full:
        lines.append(f"FwMark = {FWMARK}")
        if r["killswitch"]:
            lines.append(f"PreUp = {CLIENT_HELPER} killswitch-on %i {FWMARK}")
        lines.append(f"PostUp = {CLIENT_HELPER} reply-on %i {FWMARK}")
        lines.append(f"PostDown = {CLIENT_HELPER} reply-off %i")
    if r.get("dns"):
        lines.append(f"PostUp = {CLIENT_HELPER} dns-up %i {r['dns'].replace(',', '')}")
        lines.append(f"PreDown = {CLIENT_HELPER} dns-down %i")
    lines += ["", "[Peer]", f"# {r['name']}", f"PublicKey = {r['peer_public_key']}"]
    if r.get("preshared_key"):
        lines.append(f"PresharedKey = {r['preshared_key']}")
    lines.append(f"Endpoint = {r['endpoint']}")
    lines.append(f"AllowedIPs = {'0.0.0.0/0, ::/0' if full else r['allowed_ips']}")
    if r.get("keepalive"):
        lines.append(f"PersistentKeepalive = {r['keepalive']}")
    return "\n".join(lines) + "\n"


def _run(*cmd) -> tuple[int, str]:
    rc, out, err = svc.capture(cmd)
    return rc, out + err


def _is_up(iface) -> bool:
    return _run("wg", "show", iface)[0] == 0


def _unit(iface) -> str:
    return f"wg-quick@{iface}"


def _systemctl(action, iface) -> tuple[int, str]:
    """Start, stop or restart a tunnel through its wg-quick@ unit, so systemd
    and the pages agree on whether it runs. A failure shows the unit's log,
    as systemctl itself only says to look there."""
    rc, out = _run("systemctl", action, _unit(iface))
    if rc:
        out += _run("journalctl", "-u", _unit(iface), "-n", "15", "--no-pager", "-o", "cat")[1]
    return rc, out


def _start(iface, restart=False) -> tuple[int, str]:
    # An interface brought up by wg-quick itself (older ThothNAS, or by hand)
    # would make the unit fail with "already exists"
    out = ""
    if _is_up(iface) and _run("systemctl", "is-active", "--quiet", _unit(iface))[0]:
        out = _run("wg-quick", "down", iface)[1]
    rc, o = _systemctl("restart" if restart else "start", iface)
    return rc, out + o


def _stop(iface) -> tuple[int, str]:
    rc, out = _systemctl("stop", iface)
    if _is_up(iface):       # up outside systemd
        rc, o = _run("wg-quick", "down", iface)
        out += o
    return rc, out


def _off_system(iface) -> str:
    """Down, not at boot, no file."""
    out = _stop(iface)[1]
    out += _run("systemctl", "disable", _unit(iface))[1]
    try:
        os.remove(f"{WG_DIR}/{iface}.conf")
    except FileNotFoundError:
        pass
    return out


def _remove_remote(iface) -> str:
    """Take a connection off the system, with its kill switch."""
    return _off_system(iface) + _run(CLIENT_HELPER, "killswitch-off", iface)[1]


def _remove_tunnel(iface) -> str:
    """Take a server tunnel off the system. Returns why it's still up, or ""."""
    if not _is_up(iface) and not os.path.exists(f"{WG_DIR}/{iface}.conf"):
        return ""       # never applied
    out = _stop(iface)[1]
    if _is_up(iface):       # its file stays: wg-quick needs it to take it down
        return out.strip() or f"{iface} is still up"
    _off_system(iface)
    return ""


def _drop_peer(iface, public_key) -> str:
    """Take one client out of a tunnel, in its file and while it runs. Only
    that client: other changes still wait for Apply. Returns an error, or ""."""
    path = f"{WG_DIR}/{iface}.conf"
    try:
        with open(path) as f:
            text = f.read()
    except FileNotFoundError:
        text = ""
    parts = re.split(r"(?m)^(?=\[)", text)
    keep = [p for p in parts if not (p.startswith("[Peer]") and
                                     re.search(rf"(?m)^PublicKey\s*=\s*{re.escape(public_key)}\s*$", p))]
    if len(keep) != len(parts):
        svc.write_file(path, "".join(keep), 0o600)
    if _is_up(iface):
        rc, out = _run("wg", "set", iface, "peer", public_key, "remove")
        if rc:
            return out.strip() or f"wg set failed (exit code {rc})"
    return ""


def _full_conflict(r) -> str:
    """Two all-traffic tunnels would fight over the same routing table."""
    if r["mode"] != "all":
        return ""
    with get_db() as conn:
        others = conn.execute("SELECT name, interface FROM wg_remotes WHERE mode = 'all' AND id != ?",
                              (r["id"],)).fetchall()
    for o in others:
        if _is_up(o["interface"]):
            return f"\"{o['name']}\" is connected and already sends all internet traffic; disconnect it first"
    return ""


def write_remote(remote_id, reconnect=True):
    """Write a connection's config and set it to start at boot or not. A
    connected tunnel is reconnected so the changes take effect. Returns
    (rc, output), or None if there's no such connection."""
    with get_db() as conn:
        r = conn.execute("SELECT * FROM wg_remotes WHERE id = ?", (remote_id,)).fetchone()
    if not r:
        return None
    r = dict(r)
    iface = r["interface"]
    os.makedirs(WG_DIR, mode=0o700, exist_ok=True)
    path = f"{WG_DIR}/{iface}.conf"
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(_build_remote_config(r))
    os.replace(path + ".tmp", path)

    rc, out = 0, ""
    up = _is_up(iface)
    if up and reconnect:
        out += _stop(iface)[1]
    # The kill switch guards a connection that's on, whether or not it's up right now.
    if r["mode"] == "all" and r["killswitch"] and r["enabled"]:
        rc, o = _run(CLIENT_HELPER, "killswitch-on", iface, str(FWMARK))
    else:
        o = _run(CLIENT_HELPER, "killswitch-off", iface)[1]
    out += o
    out += _run("systemctl", "enable" if r["enabled"] else "disable", _unit(iface))[1]
    if up and reconnect:
        rc2, o = _start(iface)
        rc, out = rc or rc2, out + o
    return rc, out


def _remote_status(iface) -> dict:
    """Whether the tunnel is up and when the server last answered."""
    rc, out = _run("wg", "show", iface, "dump")
    if rc:
        return {"active": False}
    peers = out.splitlines()[1:]
    f = peers[0].split("\t") if peers else []
    return {"active": True,
            "handshake": int(f[4]) if len(f) > 6 else 0,
            "rx": int(f[5]) if len(f) > 6 else 0,
            "tx": int(f[6]) if len(f) > 6 else 0}


@wireguard_bp.route("/api/remotes")
@login_required
def list_remotes():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM wg_remotes ORDER BY name").fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d.pop("private_key")
        d.update(_remote_status(r["interface"]))
        result.append(d)
    return jsonify(result)


@wireguard_bp.route("/api/remotes/parse", methods=["POST"])
@login_required
def parse_remote():
    """Fill the form from a .conf file; nothing is saved."""
    try:
        fields, notes = _parse_conf((request.json or {}).get("config"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"fields": fields, "notes": notes})


def _save_reply(remote_id, public_key):
    rc, out = write_remote(remote_id)
    if rc:
        return jsonify({"error": "Saved, but setting it up failed: " + out.strip()[-500:]}), 500
    return jsonify({"ok": True, "id": remote_id, "public_key": public_key})


@wireguard_bp.route("/api/remotes", methods=["POST"])
@login_required
def create_remote():
    r, err = _clean_remote(request.json or {})
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        cur = conn.execute(f"INSERT INTO wg_remotes ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})",
                           tuple(r.values()))
        remote_id = cur.lastrowid
    return _save_reply(remote_id, r["public_key"])


@wireguard_bp.route("/api/remotes/<int:remote_id>", methods=["PUT"])
@login_required
def update_remote(remote_id):
    with get_db() as conn:
        old = conn.execute("SELECT * FROM wg_remotes WHERE id = ?", (remote_id,)).fetchone()
    if not old:
        return jsonify({"error": _("Not found")}), 404
    r, err = _clean_remote(request.json or {}, remote_id, dict(old))
    if err:
        return jsonify({"error": err}), 400
    if r["interface"] != old["interface"]:
        _remove_remote(old["interface"])
    with get_db() as conn:
        conn.execute(f"UPDATE wg_remotes SET {', '.join(k + ' = ?' for k in r)} WHERE id = ?",
                     (*r.values(), remote_id))
    return _save_reply(remote_id, r["public_key"])


@wireguard_bp.route("/api/remotes/<int:remote_id>", methods=["DELETE"])
@login_required
def delete_remote(remote_id):
    with get_db() as conn:
        r = conn.execute("SELECT interface FROM wg_remotes WHERE id = ?", (remote_id,)).fetchone()
        if not r:
            return jsonify({"error": _("Not found")}), 404
        _remove_remote(r["interface"])
        conn.execute("DELETE FROM wg_remotes WHERE id = ?", (remote_id,))
    return jsonify({"ok": True})


@wireguard_bp.route("/api/remotes/<int:remote_id>/command", methods=["POST"])
@login_required
def remote_command(remote_id):
    with get_db() as conn:
        r = conn.execute("SELECT * FROM wg_remotes WHERE id = ?", (remote_id,)).fetchone()
    if not r:
        return jsonify({"error": _("Not found")}), 404
    cmd = (request.json or {}).get("command")
    if cmd not in ("up", "down"):
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    if cmd == "up":
        if _is_up(r["interface"]):
            return jsonify({"ok": True})
        if err := _full_conflict(r):
            return jsonify({"error": err}), 409
    elif not _is_up(r["interface"]):
        return jsonify({"ok": True})
    rc, out = (_start if cmd == "up" else _stop)(r["interface"])
    if rc:
        return jsonify({"error": out.strip()[-500:] or f"{_unit(r['interface'])} didn't {'start' if cmd == 'up' else 'stop'}"}), 500
    return jsonify({"ok": True})


@wireguard_bp.route("/api/remotes/<int:remote_id>/config")
@login_required
def get_remote_config(remote_id):
    with get_db() as conn:
        r = conn.execute("SELECT * FROM wg_remotes WHERE id = ?", (remote_id,)).fetchone()
    if not r:
        return jsonify({"error": _("Not found")}), 404
    return jsonify({"config": _build_remote_config(dict(r))})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    with get_db() as conn:
        tunnels = [dict(r) for r in conn.execute("SELECT * FROM wg_tunnels")]
    rc = 0
    for t in tunnels:
        write(f"Tunnel {t['name']}:\n")
        rc = result_rc(write_tunnel(t["id"]), write) or rc
        if t["enabled"]:
            res, out = _start(t["interface"], restart=True)
            write(out if res else "")
            rc = res or rc
    with get_db() as conn:
        remotes = [dict(r) for r in conn.execute("SELECT * FROM wg_remotes")]
    for r in remotes:
        write(f"Connection {r['name']}:\n")
        res, out = write_remote(r["id"], reconnect=False)
        write(out)
        rc = res or rc
        if r["enabled"]:
            res, out = _start(r["interface"], restart=True)
            write(out if res else "")
            rc = res or rc
    return rc


register_apply("wireguard", restore_apply, "services", feature='wireguard')
