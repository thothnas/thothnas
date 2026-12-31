#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""HTTPS certificate: a free certificate from Let's Encrypt (or another ACME
service) for the web interface, so browsers trust it, renewed on a schedule.

lego does the work. It proves the name is ours either by answering on port 80
itself (HTTP, the name must point at this NAS from the internet) or by
adding a DNS record through the DNS provider's API (DNS, works for a NAS that
can't be reached from outside, and for *.example.com). Its account and
certificates live in LEGO_DIR; the newest certificate is copied to CERT and
KEY, which never change name, so the web interface (Settings › Server) and
other programs can point at them once. When those files change and the web
interface uses them, ThothNAS restarts to load the new certificate.
"""

import os
import re
import shutil
import socket
import subprocess
from datetime import datetime, timezone

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from config import load_config
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import notify, svc
from scheduler import sync_cron, valid_cron
from tasks import run_command, start_task, task_response

acme_bp = Blueprint("acme", __name__)

LEGO_DIR = "/etc/thothnas/acme"
CERT = os.path.join(LEGO_DIR, "thothnas.crt")
KEY = os.path.join(LEGO_DIR, "thothnas.key")
LOG_FILE = "/var/log/thothnas-acme.log"
PREFIX = "acme_"
DEFAULTS = {"email": "", "domains": "", "challenge": "http", "dns_provider": "cloudflare", "dns_env": "",
            "server": "letsencrypt", "renew_days": "30", "cron": "17 3 * * *", "enabled": "1",
            "issued_domains": "", "issued_server": ""}
SERVERS = {
    "letsencrypt": ("Let's Encrypt", "https://acme-v02.api.letsencrypt.org/directory"),
    "staging": (N_("Let's Encrypt test (certificates browsers don't trust, for trying the settings out)"),
                "https://acme-staging-v02.api.letsencrypt.org/directory"),
}
# The DNS providers people use most, first in the list; lego knows many more
COMMON_DNS = ("cloudflare", "duckdns", "desec", "digitalocean", "hetzner", "ovh", "porkbun", "namecheap",
              "gandiv5", "godaddy", "ionos", "linode", "route53", "dynu", "freemyip", "rfc2136")
DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
# No control characters either: \s leaves most of them in
EMAIL_RE = re.compile(r"^[^\s\x00-\x1f\x7f@<>,;\"]+@[^\s\x00-\x1f\x7f@<>,;\"]+\.[^\s\x00-\x1f\x7f@<>,;\"]+$")
PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,40}$")
ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}=[^\n\0]*$")
WARN_DAYS = 14
# Names only a home network knows; no public service can check them
LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".localhost", ".test",
                  ".invalid", ".example", ".intranet", ".corp", ".private")


FEATURE = register(Feature(
    id="acme", name=N_("HTTPS Certificate"), section=N_("System"), icon="fa fa-certificate",
    description=N_("A free certificate that browsers trust for the web interface, from Let's Encrypt, renewed by itself."),
    packages=["lego"],
    install_recommends=False,
))
guard_blueprint(acme_bp, "acme")


def _settings() -> dict:
    return svc.settings(PREFIX, DEFAULTS)


def _domains(s) -> list:
    return s["domains"].split()


def _lego_name(domain) -> str:
    """The file name lego gives a certificate: a wildcard's * becomes _."""
    return domain.replace("*", "_")


def _env(s) -> dict:
    env = dict(os.environ)
    if s["challenge"] == "dns":
        for line in s["dns_env"].splitlines():
            if "=" in line:
                k, v = line.strip().split("=", 1)
                env[k] = v
    return env


def _cert_info(path=CERT) -> dict:
    """Names and dates of a certificate file, or {} when there's none."""
    try:
        from cryptography import x509
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return {}
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    end = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)
    start = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)
    issuer = ", ".join(a.value for a in cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)) or \
        cert.issuer.rfc4514_string()
    return {"names": names, "issuer": issuer, "not_before": start.strftime("%Y-%m-%d"),
            "not_after": end.strftime("%Y-%m-%d"),
            "days_left": (end - datetime.now(timezone.utc)).days}


cert_info = _cert_info


def web_uses_it() -> bool:
    c = load_config()
    return bool(c.use_https and c.ssl_cert == CERT and c.ssl_key == KEY)


def _log(write):
    """write, and a copy in LOG_FILE."""
    try:
        f = open(svc.private_log(LOG_FILE), "a")
    except OSError:
        return write, lambda: None

    def both(text):
        write(text)
        f.write(text)
        f.flush()
    return both, f.close


def _port_80_free() -> str:
    """Who has port 80, or "" when lego can listen there."""
    for family, addr in ((socket.AF_INET6, "::"), (socket.AF_INET, "0.0.0.0")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((addr, 80))
            return ""
        except OSError:
            continue
    r = subprocess.run(["ss", "-Hltnp", "sport = :80"], capture_output=True, text=True)
    m = re.search(r'users:\(\("([^"]+)"', r.stdout)
    return m.group(1) if m else "another program"


def _install(s, write) -> int:
    """Copy lego's newest certificate to CERT/KEY; restart ThothNAS when it
    uses them and they changed."""
    name = _lego_name(_domains(s)[0])
    src_crt = os.path.join(LEGO_DIR, "certificates", name + ".crt")
    src_key = os.path.join(LEGO_DIR, "certificates", name + ".key")
    if not (os.path.isfile(src_crt) and os.path.isfile(src_key)):
        write(f"lego didn't leave a certificate at {src_crt}\n")
        return 1
    changed = False
    for src, dst, mode in ((src_crt, CERT, 0o644), (src_key, KEY, 0o600)):
        with open(src, "rb") as f:
            new = f.read()
        try:
            with open(dst, "rb") as f:
                changed |= f.read() != new
        except OSError:
            changed = True
        with open(dst + ".tmp", "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(new)
        os.replace(dst + ".tmp", dst)
    info = _cert_info()
    write(f"Certificate for {', '.join(info.get('names', []))}, valid until {info.get('not_after')}, "
          f"saved as {CERT} and {KEY}\n")
    if changed and web_uses_it():
        write("The web interface uses it: ThothNAS restarts in a few seconds to load it.\n")
        # From outside this process, so the task's output still gets sent
        subprocess.run(["systemd-run", "--on-active=5", "--timer-property=AccuracySec=100ms",
                        "systemctl", "restart", "thothnas.service"], capture_output=True)
    elif changed:
        write("To use it for the web interface, press \"Use for the web interface\" on this page.\n")
    return 0


def obtain(write, renew=False, interactive=True) -> int:
    """Get a certificate (renew=False), or renew the one there is when it runs
    out within renew_days. Falls back to getting one when the names or the
    service changed since the last one."""
    s = _settings()
    domains = _domains(s)
    if not domains or not s["email"]:
        write("Enter the names and an email address first.\n")
        return 1
    write, close = _log(write)
    try:
        write(f"--- {datetime.now():%Y-%m-%d %H:%M:%S} {'renew' if renew else 'get'} {' '.join(domains)}\n")
        # The reverse proxy (modules/proxy.py) has port 80: it passes the check on to lego
        from modules import proxy
        behind = proxy.acme_port() if s["challenge"] == "http" else None
        if s["challenge"] == "http" and not behind:
            busy = _port_80_free()
            if busy:
                write(f"Port 80 is in use by {busy}. The HTTP check needs it for a moment; stop {busy}, "
                      "or use the DNS check instead.\n")
                return 1
        os.makedirs(LEGO_DIR, mode=0o700, exist_ok=True)
        same = s["issued_domains"] == s["domains"] and s["issued_server"] == s["server"]
        have = os.path.isfile(os.path.join(LEGO_DIR, "certificates", _lego_name(domains[0]) + ".crt"))
        renewing = renew and same and have
        cmd = ["lego", "--path", LEGO_DIR, "--accept-tos", "--email", s["email"],
               "--server", SERVERS[s["server"]][1], "--key-type", "ec256"]
        for d in domains:
            cmd += ["--domains", d]
        if s["challenge"] == "dns":
            cmd += ["--dns", s["dns_provider"]]
        else:
            cmd += ["--http", "--http.port", f"127.0.0.1:{behind}" if behind else ":80"]
        if renewing:
            cmd += ["renew", "--days", s["renew_days"]]
            if interactive:
                cmd.append("--no-random-sleep")
        else:
            cmd.append("run")
        rc = run_command(WriteTask(write), cmd, env=_env(s), timeout=900)
        if rc:
            if s["challenge"] == "http":
                write("\nThe HTTP check needs each name to point at this NAS's public address, and port 80 on "
                      "your router forwarded to this NAS. The firewall here opens it for the check.\n")
            return rc
        if not renewing:
            svc.save_settings(PREFIX, {"issued_domains": s["domains"], "issued_server": s["server"]})
        return _install(s, write)
    finally:
        close()


def run_scheduled(_job_id, write) -> int:
    out = []

    def tee(text):
        out.append(text)
        write(text)

    rc = obtain(tee, renew=True, interactive=False)
    if rc:
        notify.send("cert", f"The HTTPS certificate for {_settings()['domains']} couldn't be renewed",
                    "".join(out)[-50000:], level="error")
    return rc


def cron_entry():
    s = _settings()
    if not is_installed("acme") or s["enabled"] != "1" or not s["domains"] or not valid_cron(s["cron"]):
        return None
    return s["cron"], 1


def check_expiry():
    """Alert while the certificate in use runs out within WARN_DAYS."""
    if not is_installed("acme"):
        return
    info = _cert_info()
    problem = None
    if info and info["days_left"] < WARN_DAYS:
        what = "has run out" if info["days_left"] < 0 else f"runs out in {info['days_left']} days"
        problem = ("error" if info["days_left"] < 3 else "warning",
                   f"The HTTPS certificate for {', '.join(info['names'])} {what}",
                   "It should have been renewed by now. See System › HTTPS Certificate and its log.")
    notify.alert("cert:expiry", "cert", problem, "The HTTPS certificate was renewed")


notify.register_check("cert", check_expiry, 6 * 3600)


# --- Routes ---

@acme_bp.route("/")
@login_required
def index():
    return render_template("acme/index.html", servers={k: _(v[0]) for k, v in SERVERS.items()})


@acme_bp.route("/api/state")
@login_required
def state():
    s = _settings()
    s["dns_env"] = "\n".join(l.split("=", 1)[0] + "=" for l in s["dns_env"].splitlines() if "=" in l)
    s["has_dns_env"] = bool(_settings()["dns_env"])
    r = svc.tail(LOG_FILE, 200)
    c = load_config()
    providers = _providers()
    return jsonify({"settings": s, "cert": _cert_info(), "cert_file": CERT, "key_file": KEY,
                    "web_uses_it": web_uses_it(), "use_https": c.use_https,
                    "providers": providers, "common": [p for p in COMMON_DNS if p in providers], "log": r})


def _providers() -> list:
    try:
        r = subprocess.run(["lego", "dnshelp"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return list(COMMON_DNS)
    # "All DNS codes:" up to lego 4.9, "Supported DNS providers:" later
    m = re.search(r"(?:All DNS codes|Supported DNS providers):\s*\n\s*(.+)", r.stdout)
    return [p.strip() for p in m.group(1).split(",") if p.strip()] if m else list(COMMON_DNS)


@acme_bp.route("/api/dnshelp/<provider>")
@login_required
def dnshelp(provider):
    """What the provider needs (its environment variables), as lego explains it."""
    if not PROVIDER_RE.match(provider):
        return jsonify({"error": _("unknown DNS provider")}), 400
    try:
        r = subprocess.run(["lego", "dnshelp", "-c", provider], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        return jsonify({"error": str(e)}), 500
    if r.returncode:
        return jsonify({"error": _("lego doesn't know the DNS provider %(name)s", name=provider)}), 404
    return jsonify({"help": r.stdout})


@acme_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    old = _settings()
    v = {k: str(d.get(k, old[k]) or "").strip() for k in ("email", "challenge", "dns_provider", "server", "cron")}
    domains = [x.lower().rstrip(".") for x in re.split(r"[\s,]+", str(d.get("domains", "")).strip()) if x]
    v["enabled"] = svc.flag(d.get("enabled", True))
    try:
        v["renew_days"] = int(d.get("renew_days") or 30)
    except (TypeError, ValueError):
        return jsonify({"error": _("renew this many days before it runs out: a number")}), 400
    if not domains:
        # No names: nothing to renew
        svc.save_settings(PREFIX, {"domains": "", "enabled": False})
        sync_cron()
        return jsonify({"ok": True})
    bad = [x for x in domains if not DOMAIN_RE.match(x)]
    if bad:
        return jsonify({"error": _("%(name)s isn't a name a certificate can be for (an IP address or a name without "
                                   "a dot, like 'nas', can't get one)", name=bad[0])}), 400
    local = [x for x in domains if x.endswith(LOCAL_SUFFIXES)]
    if local:
        return jsonify({"error": _("%(name)s is a name only your home network knows, so Let's Encrypt can't "
                                   "check it. Use a name you own on the internet (a free one from DuckDNS or deSEC "
                                   "works)", name=local[0])}), 400
    if len(domains) > 20:
        return jsonify({"error": _("up to 20 names")}), 400
    if not EMAIL_RE.match(v["email"]):
        return jsonify({"error": _("enter an email address; Let's Encrypt writes to it about problems with the "
                                   "certificate")}), 400
    if v["challenge"] not in ("http", "dns") or v["server"] not in SERVERS:
        return jsonify({"error": _("unknown kind of check or service")}), 400
    if v["challenge"] == "http" and any(x.startswith("*.") for x in domains):
        return jsonify({"error": _("a name with * can only be checked through DNS")}), 400
    if v["challenge"] == "dns" and not PROVIDER_RE.match(v["dns_provider"]):
        return jsonify({"error": _("choose your DNS provider")}), 400
    if not 1 <= v["renew_days"] <= 60:
        return jsonify({"error": _("renew 1 to 60 days before it runs out")}), 400
    if v["cron"] and not valid_cron(v["cron"]):
        return jsonify({"error": _("the schedule is not a valid cron expression")}), 400
    v["domains"] = " ".join(dict.fromkeys(domains))
    # The provider's settings: a value left empty keeps the one saved before,
    # so the page never needs to be sent the secrets
    if "dns_env" in d:
        kept = dict(l.split("=", 1) for l in old["dns_env"].splitlines() if "=" in l)
        lines = []
        for line in str(d.get("dns_env") or "").splitlines():
            line = line.strip()
            if not line:
                continue
            if not ENV_RE.match(line):
                return jsonify({"error": _("the DNS provider's settings are NAME=value lines, such as "
                                           "CF_DNS_API_TOKEN=abc123")}), 400
            k, val = line.split("=", 1)
            lines.append(f"{k}={val or kept.get(k, '')}")
        v["dns_env"] = "\n".join(lines)
    svc.save_settings(PREFIX, v)
    # The firewall's watcher opens or closes port 80 to match (firewall.services())
    sync_cron()
    return jsonify({"ok": True})


@acme_bp.route("/api/obtain", methods=["POST"])
@login_required
def obtain_now():
    renew = svc.flag((request.get_json(silent=True) or {}).get("renew"))
    return task_response(start_task("HTTPS certificate", lambda task: obtain(task.write, renew=renew)))


@acme_bp.route("/api/certificate", methods=["DELETE"])
@login_required
def remove():
    """Forget the certificate and lego's copy; the account is kept."""
    if web_uses_it():
        return jsonify({"error": _("the web interface uses this certificate; turn HTTPS off or choose other files "
                                   "on Settings › Server first")}), 409
    from modules import proxy
    if proxy.uses(CERT):
        return jsonify({"error": _("the reverse proxy uses this certificate; turn it off or choose another "
                                   "certificate on Network › Reverse proxy first")}), 409
    for f in (CERT, KEY):
        if os.path.exists(f):
            os.remove(f)
    shutil.rmtree(os.path.join(LEGO_DIR, "certificates"), ignore_errors=True)
    svc.save_settings(PREFIX, {"issued_domains": "", "issued_server": ""})
    return jsonify({"ok": True})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    """The certificate and lego's account are in the backup (configbackup
    KEY_DIRS); get a new one when the web interface expects it and it's missing."""
    sync_cron()
    if not os.path.exists(CERT) and _settings()["domains"] and web_uses_it():
        return obtain(write)
    return 0


register_apply("acme", restore_apply, "services", feature="acme")
