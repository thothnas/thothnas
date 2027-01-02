#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Keeps services on the interfaces chosen for them (Network page) when
those interfaces' addresses change: at boot, on a new DHCP lease, after a
network change.

Samba and DLNA take interface names and follow by themselves. Services that
take addresses (svc.register_listener(..., by_address=True)) are rewritten by
a watcher thread. The web interface, with [server] interfaces set, gets one
socket per address and adds or drops sockets as addresses come and go.

The console login screen shows where to open the web interface, from a file
in /etc/issue.d written at every start (server settings only change with a
restart). It names interfaces with agetty's address escape, so the address
shown follows DHCP by itself.
"""

import logging
import os
import subprocess
import threading
import time

from werkzeug.serving import WSGIRequestHandler, make_server

from features import is_installed
from modules import svc
from tasks import start_task

logger = logging.getLogger(__name__)

WATCH_SECONDS = 30
WEB_SECONDS = 5
ISSUE_FILE = "/etc/issue.d/thothnas.issue"
# Interfaces that aren't a way in from the network
NOT_REACHABLE = ("lo", "veth", "docker", "br-", "virbr", "vnet", "tap", "lxcbr", "lxdbr", "incusbr")
_started = False


def _check(tried):
    for l in svc.LISTENERS.values():
        if not l["by_address"] or not svc.listen_names(l["prefix"]) or not is_installed(l["feature"]):
            continue
        s = svc.settings(l["prefix"], {"enabled": "0", "listen_bound": ""})
        if s["enabled"] != "1":
            continue
        now = svc.listen_addresses(l["prefix"], l["single"], record=False)
        # Once per change, so a service that fails to apply isn't retried every time
        if now == s["listen_bound"].split() or tried.get(l["id"]) == now:
            continue
        tried[l["id"]] = now
        logger.info(f"{l['name']}: interface addresses now {', '.join(now)}; rewriting its settings")
        start_task(f"{l['name']}: new network address", l["apply"])


def _watch():
    tried = {}
    while True:
        time.sleep(WATCH_SECONDS)
        try:
            _check(tried)
        except Exception:
            logger.exception("Checking service listen addresses failed")


def start_watcher():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_watch, name="listen-watch", daemon=True).start()


class RequestHandler(WSGIRequestHandler):
    """Leaves out of the log the errors from browsers trying HTTPS on the plain
    HTTP port (Safari does before HTTP): a line of binary each time, and nothing
    is wrong. Other bad requests are still logged."""

    def log_error(self, format, *args):
        # A TLS handshake record. Looked for in the request, as the message may
        # only have its last word
        if not getattr(self, "raw_requestline", b"").startswith(b"\x16\x03"):
            super().log_error(format, *args)


def serve_web(app, names, port, ssl_context=None):
    """Serve the web interface on the addresses of the named interfaces, plus
    loopback, until the process ends. An interface without an address yet
    (DHCP at boot) is picked up once it has one."""
    servers = {}
    loopback = {svc.LOOPBACK, "::1"} if os.path.exists("/proc/net/if_inet6") else {svc.LOOPBACK}
    while True:
        want = set(svc.addresses(names)) | loopback
        for addr in sorted(want - servers.keys()):
            try:
                srv = make_server(addr, port, app, threaded=True, request_handler=RequestHandler,
                                  ssl_context=ssl_context)
            except (OSError, SystemExit):
                # werkzeug exits on a failed bind; try again next round
                logger.warning(f"Can't listen on {addr} port {port} yet")
                continue
            threading.Thread(target=srv.serve_forever, name=f"web-{addr}", daemon=True).start()
            servers[addr] = srv
            logger.info(f"Listening on {addr} port {port}")
        for addr in sorted(servers.keys() - want):
            srv = servers.pop(addr)
            srv.shutdown()
            srv.server_close()
            logger.info(f"Stopped listening on {addr}: the address is gone")
        time.sleep(WEB_SECONDS)


# --- The console login screen ---

def reachable_names() -> list:
    try:
        names = os.listdir("/sys/class/net")
    except OSError:
        return []
    return sorted(n for n in names if not n.startswith(NOT_REACHABLE) and not _wireguard(n))


def _wireguard(name) -> bool:
    """WireGuard tunnels, whatever they're called: a way in, but not the one to show."""
    try:
        with open(f"/sys/class/net/{name}/uevent") as f:
            return "DEVTYPE=wireguard" in f.read().split()
    except OSError:
        return False


def write_issue(cfg):
    if cfg.interfaces:
        hosts = [f"\\4{{{n}}}" for n in cfg.interfaces.split()]
    elif cfg.host in ("0.0.0.0", "::"):
        # The cards with an address now; agetty's own pick (\\4) when none has one yet
        hosts = [f"\\4{{{n}}}" for n in reachable_names()
                 if any("." in a for a in svc.addresses([n]))] or ["\\4"]
    else:
        hosts = [f"[{cfg.host}]" if ":" in cfg.host else cfg.host]
    scheme = "https" if cfg.use_https else "http"
    lines = [f"  {scheme}://{h}:{cfg.port}{cfg.basepath}/" for h in hosts]
    text = ("ThothNAS web interface:\n" + "\n".join(lines) +
            "\nCan't get in? Log in here and run: sudo tn-firstaid\n\n")
    try:
        os.makedirs(os.path.dirname(ISSUE_FILE), exist_ok=True)
        with open(ISSUE_FILE + ".tmp", "w") as f:
            f.write(text)
        os.replace(ISSUE_FILE + ".tmp", ISSUE_FILE)
    except OSError as e:
        logger.warning(f"Couldn't write the console login message: {e}")
        return
    # Consoles already showing the login prompt show the new text
    try:
        subprocess.run(["agetty", "--reload"], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pass
