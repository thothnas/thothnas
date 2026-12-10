#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Network › Dynamic DNS: keeps names such as mynas.duckdns.org pointing at the
NAS's public address when the internet provider changes it. A thread in the
server looks up the address every few minutes and tells the DNS provider only
when it changed (and once a week anyway, so free names don't expire).

Providers that refuse for good (wrong login, unknown name) aren't asked again
until the entry is saved: the dyndns2 rules say a client that keeps sending
those gets blocked. Other failures are tried again later, waiting longer
each time."""

import base64
import ipaddress
import json
import logging
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request

from auth import is_admin, login_required, operate
from db import get_db, get_row, save_row
from i18n import N_, gettext as _, ngettext
from modules import notify

logger = logging.getLogger(__name__)
ddns_bp = Blueprint("ddns", __name__)

CLIENT_NAME = "ThothNAS - NAS - 1.0"
CHECK_EVERY = 300                 # seconds between address checks
REFRESH_AFTER = 7 * 86400         # tell the provider again even without a change
MAX_BACKOFF = 3600
TIMEOUT = 20

HOST_RE = re.compile(r"^(?=.{1,253}$)(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
SERVER_RE = re.compile(r"^[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$")
SECRET_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,500}$")

# Where the public address is looked up; each answers with the address alone
LOOKUP = {4: ("https://ipv4.icanhazip.com", "https://api.ipify.org"),
          6: ("https://ipv6.icanhazip.com", "https://api6.ipify.org")}

# id -> what the form asks for. fields: which of username / secret / server /
# domain it needs, with the label to show; v6: whether it takes IPv6 at all
PROVIDERS = {
    "duckdns": {"name": "DuckDNS", "v6": True, "fields": {"secret": N_("Token")},
                "hint": N_("The name is yourname.duckdns.org; the token is on duckdns.org once you sign in.")},
    "cloudflare": {"name": "Cloudflare", "v6": True, "fields": {"secret": N_("API token")},
                   "hint": N_("Make an API token with Zone › DNS › Edit for the domain. The record is created if "
                           "it isn't there; one that already exists keeps its proxy setting.")},
    "noip": {"name": "No-IP", "v6": True, "fields": {"username": N_("User name or DDNS key user"),
                                                       "secret": N_("Password or DDNS key")},
             "hint": N_("Free No-IP names must be confirmed on their site every 30 days.")},
    "dynu": {"name": "Dynu", "v6": True, "fields": {"username": N_("User name"), "secret": N_("Password or IP update password")}},
    "desec": {"name": "deSEC (dedyn.io)", "v6": True, "fields": {"secret": N_("Token")}},
    "ovh": {"name": "OVH DynHost", "v6": False, "fields": {"username": N_("DynHost user name"), "secret": N_("Password")}},
    "freedns": {"name": "FreeDNS (afraid.org)", "v6": True, "fields": {"secret": N_("Update token")},
                "hint": N_("The token is the last part of the name's 'version 2' update address on afraid.org.")},
    "namecheap": {"name": "Namecheap", "v6": False, "fields": {"domain": N_("Domain"), "secret": N_("Dynamic DNS password")},
                  "hint": N_("Name is the full name (nas.example.com, or example.com itself); domain is "
                          "example.com. The password is on the domain's Advanced DNS page.")},
    "dyndns2": {"name": N_("Other (dyndns2 protocol)"), "v6": True,
                "fields": {"server": N_("Update server"), "username": N_("User name"), "secret": N_("Password")},
                "hint": N_("Most providers take this protocol. Server is like members.dyndns.org or "
                        "dyndns.example.com/nic/update.")},
    "url": {"name": N_("Other (update address)"), "v6": True, "fields": {"secret": N_("Update address")},
            "hint": N_("An https:// address to call. {ip4}, {ip6} and {hostname} in it are replaced with the "
                    "addresses and the name.")},
}

def _translated(providers) -> dict:
    """The table with its labels and hints in the reader's language."""
    return {k: {**v, "name": _(v["name"]), "fields": {f: _(label) for f, label in v["fields"].items()},
                **({"hint": _(v["hint"])} if "hint" in v else {})} for k, v in providers.items()}


# dyndns2 servers of the providers above, and how each takes an IPv6 address
DYNDNS2 = {"noip": ("dynupdate.no-ip.com/nic/update", "comma"),
           "dynu": ("api.dynu.com/nic/update", "myipv6"),
           "desec": ("update.dedyn.io/", "myipv6"),
           "ovh": ("www.ovh.com/nic/update?system=dyndns", None)}
# dyndns2 answers: these mean stop asking; others are worth trying again
HARD = ("badauth", "nohost", "notfqdn", "abuse", "!donator", "badagent", "badsys", "numhost", "!yours",
        "nochg-abuse")


# Providers that make the NAS call an address someone typed: administrators
# only, since a role (modules/roles.py) could aim them at the NAS's own network
ADMIN_ONLY = ("url", "dyndns2")


class HardError(Exception):
    """The provider refused for good: don't ask again until the entry changes."""


# --- Looking up the public address ---

def _get(url, headers=None, data=None, method=None, timeout=TIMEOUT):
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", CLIENT_NAME)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(65536).decode(errors="replace")


def web_address(family, get=_get):
    """The address the internet sees for this NAS, or None."""
    for url in LOOKUP[family]:
        try:
            _x, text = get(url)
            ip = ipaddress.ip_address(text.strip())
        except (OSError, ValueError, urllib.error.URLError):
            continue
        if ip.version == family and ip.is_global:
            return str(ip)
    return None


def interface_ipv6(run=subprocess.run):
    """The first global, lasting IPv6 address on an interface (not a temporary
    privacy address, which changes every day): with IPv6 there's no NAT, so
    the NAS's own address is the one to publish."""
    try:
        r = run(["ip", "-j", "-6", "addr", "show", "scope", "global"], capture_output=True, text=True, timeout=10)
        links = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    for link in links:
        if link.get("ifname", "").startswith(("docker", "br-", "veth", "virbr", "lxc", "tailscale", "wg")):
            continue
        for a in link.get("addr_info", []):
            if a.get("temporary") or a.get("deprecated") or a.get("tentative") or a.get("dadfailed"):
                continue
            try:
                ip = ipaddress.ip_address(a.get("local", ""))
            except ValueError:
                continue
            if ip.version == 6 and ip.is_global:
                return str(ip)
    return None


def current_addresses(hosts, get=_get, run=subprocess.run) -> dict:
    """{4: ip, "web6": ip, "interface6": ip}, looking up only what the hosts use."""
    out = {}
    if any(h["ipv4"] for h in hosts):
        out[4] = web_address(4, get)
    if any(h["ipv6"] == "web" for h in hosts):
        out["web6"] = web_address(6, get)
    if any(h["ipv6"] == "interface" for h in hosts):
        out["interface6"] = interface_ipv6(run)
    return out


def wanted(host, addrs):
    """(ip4, ip6) this host should point at; None where it doesn't publish one."""
    ip4 = addrs.get(4) if host["ipv4"] else None
    ip6 = addrs.get(f"{host['ipv6']}6") if host["ipv6"] and PROVIDERS[host["provider"]]["v6"] else None
    return ip4, ip6


# --- Telling the provider ---

def _basic(user, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def _dyndns2(server, user, password, hostname, ip4, ip6, v6style, get):
    url = server if server.startswith("https://") else "https://" + server
    if "/" not in url[len("https://"):]:
        url += "/nic/update"
    params = {"hostname": hostname}
    if v6style == "comma":
        params["myip"] = ",".join(filter(None, (ip4, ip6)))
    else:
        if ip4:
            params["myip"] = ip4
        if ip6 and v6style == "myipv6":
            params["myipv6"] = ip6
    url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    try:
        _x, text = get(url, headers=_basic(user, password))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise HardError("the provider refused the user name or password")
        raise
    word = (text.strip().split() or [""])[0].lower()
    if word in ("good", "nochg"):
        return text.strip()
    if word in HARD:
        raise HardError(f"the provider answered {text.strip()[:200]!r}")
    raise RuntimeError(f"the provider answered {text.strip()[:200]!r}")


def _cloudflare(host, ip4, ip6, get):
    api = "https://api.cloudflare.com/client/v4"
    auth = {"Authorization": f"Bearer {host['secret']}", "Content-Type": "application/json"}

    def call(path, method=None, body=None):
        try:
            _x, text = get(api + path, headers=auth, method=method,
                          data=json.dumps(body).encode() if body is not None else None)
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            if e.code in (401, 403):
                raise HardError("Cloudflare refused the API token (it needs Zone › DNS › Edit)")
        data = json.loads(text)
        if not data.get("success"):
            raise RuntimeError("Cloudflare: " + "; ".join(e.get("message", "") for e in data.get("errors", [])))
        return data["result"]

    name = host["hostname"].lower()
    labels = name.split(".")
    zone = None
    for i in range(len(labels) - 1):
        found = call("/zones?" + urllib.parse.urlencode({"name": ".".join(labels[i:])}))
        if found:
            zone = found[0]["id"]
            break
    if not zone:
        raise HardError(f"no Cloudflare zone this token can reach holds {name}")
    done = []
    for rtype, ip in (("A", ip4), ("AAAA", ip6)):
        if not ip:
            continue
        recs = call(f"/zones/{zone}/dns_records?" + urllib.parse.urlencode({"type": rtype, "name": name}))
        if recs and recs[0]["content"] == ip:
            done.append(f"{rtype} already {ip}")
        elif recs:
            call(f"/zones/{zone}/dns_records/{recs[0]['id']}", "PATCH", {"content": ip})
            done.append(f"{rtype} set to {ip}")
        else:
            call(f"/zones/{zone}/dns_records", "POST", {"type": rtype, "name": name, "content": ip, "ttl": 1,
                                                         "proxied": False})
            done.append(f"{rtype} {ip} created")
    return ", ".join(done)


def send_update(host, ip4, ip6, get=_get) -> str:
    """Tell the provider; returns its answer. Raises HardError, or another
    exception for a failure worth trying again."""
    p, name, secret = host["provider"], host["hostname"], host["secret"] or ""
    if p == "duckdns":
        sub = name[:-len(".duckdns.org")] if name.endswith(".duckdns.org") else name
        params = {"domains": sub, "token": secret}
        params.update({k: v for k, v in (("ip", ip4), ("ipv6", ip6)) if v})
        _x, text = get("https://www.duckdns.org/update?" + urllib.parse.urlencode(params))
        if text.strip() != "OK":
            raise HardError("DuckDNS refused the name or token")
        return "OK"
    if p == "cloudflare":
        return _cloudflare(host, ip4, ip6, get)
    if p in DYNDNS2:
        server, v6style = DYNDNS2[p]
        user = name if p == "desec" else host["username"]
        return _dyndns2(server, user, secret, name, ip4, ip6, v6style, get)
    if p == "dyndns2":
        return _dyndns2(host["server"], host["username"], secret, name, ip4, ip6, "myipv6", get)
    if p == "freedns":
        answers = []
        for base, ip in (("https://sync.afraid.org", ip4), ("https://v6.sync.afraid.org", ip6)):
            if ip:
                _x, text = get(f"{base}/u/{urllib.parse.quote(secret, safe='')}/?" + urllib.parse.urlencode({"ip": ip}))
                if text.strip().upper().startswith("ERROR"):
                    raise HardError(f"FreeDNS answered {text.strip()[:200]!r}")
                answers.append(text.strip()[:200])
        return "; ".join(answers)
    if p == "namecheap":
        domain = host["domain"].lower()
        sub = "@" if name.lower() == domain else name[:-(len(domain) + 1)]
        _x, text = get("https://dynamicdns.park-your-domain.com/update?" + urllib.parse.urlencode(
            {"host": sub, "domain": domain, "password": secret, "ip": ip4 or ""}))
        m = re.search(r"<ErrCount>(\d+)</ErrCount>", text)
        if not m or m.group(1) != "0":
            err = re.search(r"<Err1>([^<]*)</Err1>", text)
            raise HardError(f"Namecheap: {err.group(1) if err else 'the update was refused'}")
        return "OK"
    if p == "url":
        url = secret
        for k, v in (("{ip4}", ip4 or ""), ("{ip6}", ip6 or ""), ("{hostname}", name)):
            url = url.replace(k, urllib.parse.quote(v, safe=""))
        status, text = get(url)
        return f"HTTP {status}: {text.strip()[:200]}"
    raise HardError(f"unknown provider {p}")


# --- The updater ---

def _hosts(enabled_only=False) -> list:
    with get_db() as conn:
        sql = "SELECT * FROM ddns_hosts" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY hostname"
        return [dict(r) for r in conn.execute(sql)]


def _record(host_id, **values):
    values["last_run"] = f"{datetime.now():%Y-%m-%d %H:%M:%S}"
    cols = ", ".join(f"{k} = ?" for k in values)
    with get_db() as conn:
        conn.execute(f"UPDATE ddns_hosts SET {cols} WHERE id = ?", (*values.values(), host_id))


def update_host(host, addrs, force=False, now=None, get=_get) -> str:
    """Bring one host up to date when needed; returns what happened ("" for
    nothing to do)."""
    now = int(now or time.time())
    if host["stopped"] and not force:
        return ""
    if not force and host["next_try"] and now < host["next_try"]:
        return ""
    ip4, ip6 = wanted(host, addrs)
    if not ip4 and not ip6:
        if force:
            _record(host["id"], last_result="couldn't find out the public address")
        return "no address"
    same = ip4 == (host["last_ip4"] or None) and ip6 == (host["last_ip6"] or None)
    if same and not force and now - (host["last_ok"] or 0) < REFRESH_AFTER and not host["fail_count"]:
        return ""
    label = host["hostname"]
    try:
        answer = send_update(host, ip4, ip6, get)
    except HardError as e:
        _record(host["id"], last_result=f"stopped: {e}", stopped=1, fail_count=host["fail_count"] + 1)
        notify.alert(f"ddns-{host['id']}", "ddns", ("error", f"Dynamic DNS: {label} can't be updated",
                     f"{e}.\n\nThothNAS stopped updating {label}. Fix the entry on Network › Dynamic DNS and "
                     "save it to start again."))
        return f"stopped: {e}"
    except Exception as e:
        fails = host["fail_count"] + 1
        wait = min(MAX_BACKOFF, CHECK_EVERY * 2 ** (fails - 1))
        _record(host["id"], last_result=f"failed, trying again later: {e}", fail_count=fails, next_try=now + wait)
        if fails >= 3:
            notify.alert(f"ddns-{host['id']}", "ddns", ("warning", f"Dynamic DNS: {label} isn't being updated",
                         f"The last {fails} tries failed. The last one: {e}"))
        return f"failed: {e}"
    changed = not same
    _record(host["id"], last_result=answer or "OK", last_ip4=ip4 or "", last_ip6=ip6 or "", last_ok=now,
            fail_count=0, next_try=0, stopped=0)
    notify.alert(f"ddns-{host['id']}", "ddns", None, ok_subject=f"Dynamic DNS: {label} is updated again")
    if changed and (host["last_ip4"] or host["last_ip6"]):
        notify.send("ddns", f"{label} now points at {', '.join(filter(None, (ip4, ip6)))}",
                    f"The public address changed, and {label} was updated.", level="info")
    return "updated"


def update_all(force_id=None, get=_get, run=subprocess.run) -> dict:
    hosts = [h for h in _hosts(enabled_only=force_id is None) if force_id is None or h["id"] == force_id]
    addrs = current_addresses(hosts, get, run)
    return {h["id"]: update_host(h, addrs, force=force_id is not None, get=get) for h in hosts}


_started = False
_lock = threading.Lock()


def _run():
    time.sleep(30)
    while True:
        try:
            with _lock:
                update_all()
        except Exception:
            logger.exception("dynamic DNS update failed")
        time.sleep(CHECK_EVERY)


def start_updater():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_run, name="ddns", daemon=True).start()


# --- Routes ---

def _public(h) -> dict:
    """A host for the page: the secret stays here."""
    out = {k: v for k, v in h.items() if k != "secret"}
    out["has_secret"] = bool(h.get("secret"))
    return out


def _values(d, old=None) -> dict:
    p = str(d.get("provider") or "")
    if p not in PROVIDERS:
        raise ValueError(_("choose a provider"))
    fields = PROVIDERS[p]["fields"]
    v = {"provider": p, "hostname": str(d.get("hostname") or "").strip().lower().rstrip("."),
         "username": str(d.get("username") or "").strip() if "username" in fields else "",
         "server": str(d.get("server") or "").strip() if "server" in fields else "",
         "domain": str(d.get("domain") or "").strip().lower().rstrip(".") if "domain" in fields else "",
         "ipv4": 1 if d.get("ipv4", True) else 0,
         "ipv6": str(d.get("ipv6") or "") if PROVIDERS[p]["v6"] else "",
         "enabled": 1 if d.get("enabled", True) else 0, "comment": str(d.get("comment") or "").strip()}
    secret = str(d.get("secret") or "")
    if not secret and old and old["provider"] == p:
        # Someone with a role keeps the stored secret only for the same name:
        # an administrator's Cloudflare token could otherwise be pointed at
        # any other name it reaches (mail.example.com)
        if not is_admin() and any(v[k] != (old[k] or "") for k in ("hostname", "domain", "username", "server")):
            raise ValueError(_("%(field)s: enter it again to change the name", field=_(fields['secret'])))
        secret = old["secret"] or ""
    v["secret"] = secret
    if not HOST_RE.match(v["hostname"]) or "." not in v["hostname"]:
        raise ValueError(_("enter the full name, such as mynas.duckdns.org"))
    if v["ipv6"] not in ("", "web", "interface"):
        raise ValueError(_("choose where the IPv6 address comes from"))
    if not v["ipv4"] and not v["ipv6"]:
        raise ValueError(_("publish an IPv4 address, an IPv6 address or both"))
    if "username" in fields and not re.match(r"^[^\x00-\x1f:]{1,200}$", v["username"]):
        raise ValueError(_("%(field)s is required", field=_(fields['username'])))
    if "server" in fields and not SERVER_RE.match(re.sub(r"^https://", "", v["server"])):
        raise ValueError(_("enter the update server, such as members.dyndns.org"))
    if "domain" in fields and (not HOST_RE.match(v["domain"]) or not (
            v["hostname"] == v["domain"] or v["hostname"].endswith("." + v["domain"]))):
        raise ValueError(_("the domain is the end of the name, such as example.com for nas.example.com"))
    if not SECRET_RE.match(secret):
        raise ValueError(_("%(field)s is required", field=_(fields['secret'])))
    if p == "url" and not re.match(r"^https?://[^\s]+$", secret):
        raise ValueError(_("the update address starts with https://"))
    if p == "duckdns" and not re.match(r"^[0-9a-f-]{36}$", secret):
        raise ValueError(_("a DuckDNS token looks like 8f1e2d3c-4b5a-6978-8f9e-0a1b2c3d4e5f"))
    if v["comment"] and "\n" in v["comment"]:
        raise ValueError(_("the comment is one line"))
    return v


@ddns_bp.route("/")
@login_required
def index():
    return render_template("ddns/index.html")


@ddns_bp.route("/api/state")
@login_required
def state():
    every = _translated(PROVIDERS)
    providers = every if is_admin() else {k: v for k, v in every.items() if k not in ADMIN_ONLY}
    return jsonify({"hosts": [_public(h) for h in _hosts()], "providers": providers, "all_providers": every,
                    "every": CHECK_EVERY})


@ddns_bp.route("/api/address")
@login_required
def address():
    """What the internet sees now, for the page to show."""
    return jsonify({"ipv4": web_address(4), "ipv6": web_address(6), "interface6": interface_ipv6()})


@ddns_bp.route("/api/hosts", methods=["POST"])
@ddns_bp.route("/api/hosts/<int:host_id>", methods=["PUT"])
@login_required
def save_host(host_id=None):
    old = get_row("ddns_hosts", host_id) if host_id else None
    if host_id and not old:
        return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    try:
        v = _values(request.get_json(silent=True) or {}, old)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    refused = _admin_only(v["provider"], old)
    if refused:
        return refused
    # A saved entry starts again: errors from before may be fixed now
    v.update(stopped=0, fail_count=0, next_try=0)
    if old and (old["hostname"], old["provider"]) != (v["hostname"], v["provider"]):
        v.update(last_ip4="", last_ip6="", last_ok=0)
    new_id = save_row("ddns_hosts", host_id, v)
    notify.alert(f"ddns-{new_id}", "ddns", None)
    return jsonify({"ok": True, "id": new_id})


def _admin_only(provider, old=None):
    if is_admin() or (provider not in ADMIN_ONLY and not (old and old["provider"] in ADMIN_ONLY)):
        return None
    return jsonify({"error": _("only administrators can set up the other-provider entries")}), 403


@ddns_bp.route("/api/hosts/<int:host_id>", methods=["DELETE"])
@login_required
def delete_host(host_id):
    old = get_row("ddns_hosts", host_id)
    refused = old and _admin_only(old["provider"], old)
    if refused:
        return refused
    with get_db() as conn:
        conn.execute("DELETE FROM ddns_hosts WHERE id = ?", (host_id,))
    notify.alert(f"ddns-{host_id}", "ddns", None)
    return jsonify({"ok": True})


@ddns_bp.route("/api/hosts/<int:host_id>/update", methods=["POST"])
@login_required
@operate
def update_now(host_id):
    if not get_row("ddns_hosts", host_id):
        return jsonify({"error": _("no such name")}), 404
    with _lock:
        result = update_all(force_id=host_id).get(host_id, "")
    host = get_row("ddns_hosts", host_id)
    if result.startswith(("stopped", "failed")) or result == "no address":
        return jsonify({"error": host["last_result"] or result}), 502
    return jsonify({"ok": True, "result": host["last_result"]})
