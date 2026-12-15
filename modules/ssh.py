# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""SSH: the system's own SSH server (ssh.service, or ssh.socket where the
release starts it on demand).

ThothNAS writes its settings to CONF and includes that from the first line
of /etc/ssh/sshd_config (a marked line of its own). sshd keeps the first
value it reads for most options, so these win over the rest of the file,
whether that's Debian's default or an older setup that puts its Include
last. Port and ListenAddress add up instead, so ports set elsewhere are
shown as a warning rather than edited away.

Nothing is written until the settings are saved once: until then the page
shows what sshd uses now. Public keys added here are kept in KEYS_DIR/<user>,
next to each user's own ~/.ssh/authorized_keys.
"""

import grp
import os
import pwd
import re
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from config import load_config
from db import get_setting, set_setting
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _, ngettext
from restore import WriteTask, register_apply
from modules import svc
from tasks import start_task, task_response

ssh_bp = Blueprint("ssh", __name__)

SERVICE = "ssh.service"
SOCKET = "ssh.socket"
SSHD = "/usr/sbin/sshd"
MAIN = "/etc/ssh/sshd_config"
CONF = "/etc/ssh/thothnas_sshd_config"
INCLUDE = f"Include {CONF}"
MARK = "# Added by ThothNAS (Network > SSH): read first, so its settings win"
KEYS_DIR = "/etc/thothnas/ssh-keys"
# Ubuntu starts sshd from ssh.socket, with the ports taken from sshd_config
GENERATOR = "/usr/lib/systemd/system-generators/sshd-socket-generator"
PREFIX = "ssh_"
MANAGED = PREFIX + "managed"
DEFAULTS = {"enabled": "1", "port": "22", "root_login": "prohibit-password", "password": "1", "pubkey": "1",
            "forwarding": "1", "groups": "", "extra": ""}
ROOT_LOGIN = ("no", "prohibit-password", "yes")
GROUP_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\$?$")
KEY_RE = re.compile(r"^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-\S+|sk-\S+)\s+\S+")
# Options ThothNAS sets itself, or that would change what follows them
RESERVED = ("match", "include", "port", "listenaddress", "authorizedkeysfile")


def _in_use() -> str:
    return _("the SSH server is running; turn it off first") if _running() else ""


DROPBEAR_UNIT = "/usr/lib/systemd/system/dropbear.service"


def _unavailable() -> str:
    # Both take port 22, and openssh-server's install fails when it can't start
    if not os.path.exists(DROPBEAR_UNIT):
        return ""
    if svc.dietpi():
        return _("Dropbear, DietPi's SSH server, is installed; to let ThothNAS run the SSH server, "
                 "choose OpenSSH as the SSH server in dietpi-software")
    return _("the Dropbear SSH server is installed; remove it first (apt remove dropbear)")


FEATURE = register(Feature(
    id="ssh", name=N_("SSH server"), section=N_("Network"), icon="fa fa-key",
    description=N_("Log in to this NAS's command line from another computer, and choose who may and how."),
    packages=["openssh-server"],
    install_recommends=False,
    in_use=_in_use,
    unavailable=_unavailable,
))
guard_blueprint(ssh_bp, "ssh")


def _sshd(*args):
    # sshd won't check its configuration without this folder, which only
    # exists while the service runs
    os.makedirs("/run/sshd", mode=0o755, exist_ok=True)
    try:
        return subprocess.run([SSHD, *args], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess([SSHD, *args], 1, "", str(e))


def effective() -> dict:
    """{option: [values]} as sshd reads its configuration now. Options are
    lowercased: newer OpenSSH prints them as written in sshd_config."""
    out = {}
    for line in _sshd("-T").stdout.splitlines():
        k, _x, v = line.partition(" ")
        out.setdefault(k.lower(), []).append(v)
    return out


def ports() -> list:
    """The ports sshd listens on; none when it isn't installed."""
    if not os.path.exists(SSHD):
        return []
    return effective().get("port") or ["22"]


def _socket_mode() -> bool:
    return os.path.exists(GENERATOR) or _is_enabled(SOCKET)


def _is_enabled(unit) -> bool:
    r = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True)
    return r.stdout.strip() in ("enabled", "enabled-runtime")


def _running() -> bool:
    return svc.active(SERVICE) or svc.active(SOCKET)


def _current() -> dict:
    """The settings as sshd has them now, for a page that hasn't been saved yet."""
    e = effective()
    one = lambda k, d: (e.get(k) or [d])[0]
    root = one("permitrootlogin", "prohibit-password")
    groups = " ".join(" ".join(e.get("allowgroups", [])).split())
    return {"enabled": "1" if _is_enabled(SERVICE) or _is_enabled(SOCKET) else "0",
            "port": (e.get("port") or ["22"])[0],
            "root_login": "prohibit-password" if root == "without-password" else root if root in ROOT_LOGIN else "no",
            "password": "1" if one("passwordauthentication", "yes") == "yes" else "0",
            "pubkey": "1" if one("pubkeyauthentication", "yes") == "yes" else "0",
            "forwarding": "0" if one("allowtcpforwarding", "yes") == "no" else "1",
            "groups": "" if groups == "*" else groups, "extra": ""}


def managed() -> bool:
    return get_setting(MANAGED) == "1"


def _settings() -> dict:
    return svc.settings(PREFIX, DEFAULTS) if managed() else _current()


def _users() -> list:
    # root too: it may be allowed in with a key only
    return ["root"] + sorted(u.pw_name for u in pwd.getpwall() if 1000 <= u.pw_uid < 60000)


def _conf(s, addrs=None) -> str:
    out = ["# Generated by ThothNAS - do not edit, changes will be overwritten",
           f"# Read first from {MAIN}, so these settings win over the rest of it",
           f"Port {int(s['port'])}"]
    out += [f"ListenAddress {a}" for a in addrs or []]
    out += [f"PermitRootLogin {s['root_login']}",
            f"PasswordAuthentication {'yes' if s['password'] == '1' else 'no'}"]
    if s["password"] != "1":
        # Otherwise PAM can still ask for the password
        out.append("KbdInteractiveAuthentication no")
    out += [f"PubkeyAuthentication {'yes' if s['pubkey'] == '1' else 'no'}",
            f"AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2 {KEYS_DIR}/%u",
            f"AllowTcpForwarding {'yes' if s['forwarding'] == '1' else 'no'}",
            f"AllowGroups {s['groups'] or '*'}"]
    if s["extra"].strip():
        out += ["", "# Extra options", s["extra"].strip()]
    return "\n".join(out) + "\n"


def _with_include(text) -> str:
    """sshd_config with ThothNAS's marked Include as its first line."""
    lines = [l for l in text.splitlines() if l.strip() not in (MARK, INCLUDE)]
    return "\n".join([MARK, INCLUDE, *lines]) + "\n"


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _write(path, text, mode=0o644) -> bool:
    return svc.write_file(path, text, mode)


def _put_back(path, old):
    if old is None:
        if os.path.exists(path):
            os.remove(path)
    else:
        _write(path, old)


def _systemctl(write, *args) -> int:
    return svc.systemctl(*args, write=write)


def _start_stop(enabled, write) -> int:
    if _socket_mode():
        # The generator turns sshd_config's ports into the socket's
        _systemctl(write, "daemon-reload")
        if not enabled:
            _systemctl(write, "disable", "--now", SOCKET)
            return svc.apply(SERVICE, False, write)
        _systemctl(write, "enable", SOCKET)
        # Sessions already open keep running: only the listener restarts
        rc = _systemctl(write, "restart", SOCKET)
        if svc.active(SERVICE):
            rc |= _systemctl(write, "reload", SERVICE)
        write("SSH is on.\n" if not rc else "")
        return rc
    # A reload rereads the ports too, and keeps the open sessions
    return svc.apply(SERVICE, enabled, write, action="reload-or-restart")


def apply(task) -> int:
    write = task.write
    s = _settings()
    if not managed():
        # Saved as they are now the first time anything here is applied
        # (the Network page choosing interfaces), so nothing else changes
        svc.save_settings(PREFIX, s)
        set_setting(MANAGED, "1")
    if not os.path.exists(SSHD):
        write("The SSH server is not installed.\n")
        return 1
    os.makedirs(KEYS_DIR, exist_ok=True)
    os.chmod(KEYS_DIR, 0o755)
    old_conf, old_main = _read(CONF), _read(MAIN)
    _write(CONF, _conf(s, svc.listen_addresses(PREFIX)))
    _write(MAIN, _with_include(old_main or ""))
    t = _sshd("-t")
    if t.returncode:
        _put_back(CONF, old_conf)
        _put_back(MAIN, old_main)
        write(f"sshd refused the new settings, so the old ones were kept:\n{t.stderr or t.stdout}")
        return t.returncode or 1
    extra = sorted(set(ports()) - {str(s["port"])})
    if extra:
        write(f"Warning: another setting also makes SSH listen on port {', '.join(extra)} "
              f"(look for Port lines in {MAIN} and /etc/ssh/sshd_config.d/).\n")
    rc = _start_stop(s["enabled"] == "1", write)
    _sync_fail2ban(write)
    return rc


def _sync_fail2ban(write):
    """fail2ban's SSH jail blocks the port SSH is on now."""
    if not is_installed("fail2ban"):
        return
    from modules import fail2ban
    if svc.settings(fail2ban.PREFIX, fail2ban.DEFAULTS)["enabled"] == "1":
        fail2ban.apply(write)


def _fingerprints() -> list:
    out = []
    for name in sorted(os.listdir("/etc/ssh")) if os.path.isdir("/etc/ssh") else []:
        if name.startswith("ssh_host_") and name.endswith("_key.pub"):
            r = subprocess.run(["ssh-keygen", "-l", "-f", os.path.join("/etc/ssh", name)],
                               capture_output=True, text=True)
            if r.returncode == 0:
                out.append(r.stdout.strip())
    return out


def _sessions() -> int:
    r = subprocess.run(["ss", "-Htn", "state", "established"], capture_output=True, text=True)
    mine = {f":{p}" for p in ports()}
    return sum(1 for l in r.stdout.splitlines() if len(l.split()) >= 3
               and any(l.split()[2].endswith(p) for p in mine))


# --- Routes ---

@ssh_bp.route("/")
@login_required
def index():
    return render_template("ssh/index.html")


@ssh_bp.route("/api/state")
@login_required
def state():
    keys = {}
    if os.path.isdir(KEYS_DIR):
        for u in sorted(os.listdir(KEYS_DIR)):
            keys[u] = _read(os.path.join(KEYS_DIR, u)) or ""
    s = _settings()
    return jsonify({"settings": s, "managed": managed(), "active": _running(), "socket": _socket_mode(),
                    "ports": ports(), "fingerprints": _fingerprints(), "sessions": _sessions(),
                    "users": _users(), "keys": keys, "listen": " ".join(svc.listen_names(PREFIX))})


def _values(d) -> dict:
    try:
        port = int(d.get("port") or 22)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ValueError(_("the port must be 1 to 65535"))
    if port == load_config().port:
        raise ValueError(_("that port is ThothNAS's own"))
    if is_installed("sftp") and str(port) == svc.settings("sftp_", {"port": "222"})["port"]:
        raise ValueError(_("the SFTP server uses that port"))
    root = str(d.get("root_login", "prohibit-password"))
    if root not in ROOT_LOGIN:
        raise ValueError(_("choose how root may log in"))
    if not svc.flag(d.get("password")) and not svc.flag(d.get("pubkey")):
        raise ValueError(_("allow passwords, keys or both"))
    groups = str(d.get("groups", "")).replace(",", " ").split()
    for g in groups:
        if not GROUP_RE.match(g):
            raise ValueError(_("not a group name: %(name)s", name=g))
        try:
            grp.getgrnam(g)
        except KeyError:
            raise ValueError(_("there is no group named %(name)s", name=g))
    extra = "\n".join(l.rstrip() for l in str(d.get("extra", "")).strip().splitlines())
    for line in extra.splitlines():
        word = line.strip().split()[0].lower() if line.strip() else ""
        if not word or word.startswith("#"):
            continue
        if not re.match(r"^[a-z]+$", word):
            raise ValueError(_("not an sshd option: %(line)s", line=line[:40]))
        if word in RESERVED:
            raise ValueError(_("Match, Include, Port, ListenAddress and AuthorizedKeysFile can't be added here"))
    return {"enabled": svc.flag(d.get("enabled")), "port": port, "root_login": root,
            "password": svc.flag(d.get("password")), "pubkey": svc.flag(d.get("pubkey")),
            "forwarding": svc.flag(d.get("forwarding")), "groups": " ".join(groups), "extra": extra}


@ssh_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    try:
        v = _values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    svc.save_settings(PREFIX, v)
    set_setting(MANAGED, "1")
    return task_response(start_task("SSH server", apply))


@ssh_bp.route("/api/keys/<username>", methods=["PUT"])
@login_required
def put_keys(username):
    if username not in _users():
        return jsonify({"error": _("no such user")}), 404
    keys = str((request.get_json(silent=True) or {}).get("keys", "")).strip()
    for line in keys.splitlines():
        if line.strip() and not KEY_RE.match(line.strip()):
            return jsonify({"error": _("not a public key: %(text)s…", text=line[:40])}), 400
    os.makedirs(KEYS_DIR, exist_ok=True)
    path = os.path.join(KEYS_DIR, username)
    if keys:
        _write(path, keys + "\n")
    elif os.path.exists(path):
        os.remove(path)
    note = "" if managed() else ("Saved. They work once the settings above have been saved here once, "
                                 "which tells SSH to read them.")
    return jsonify({"ok": True, "note": note})


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    if not managed():
        write("SSH: left as it is (never set up in ThothNAS).\n")
        return 0
    return apply(WriteTask(write))


register_apply("ssh", restore_apply, "services", feature="ssh")


def _forget_account(kind, name):
    """A deleted group out of AllowGroups, unless it's the last: none there
    lets everyone in."""
    if kind != "group" or not managed():
        return False, []
    s = _settings()
    groups = s["groups"].split()
    if name not in groups:
        return False, []
    if groups == [name]:
        return False, [f"SSH still lets in only the group {name}: without it everyone could log in. "
                       "Choose the groups on the SSH page."]
    svc.save_settings(PREFIX, {**s, "groups": " ".join(g for g in groups if g != name)})
    return True, []


svc.register_account_refs(_forget_account, restore_apply)
svc.register_listener("ssh", "SSH", "ssh", PREFIX, apply, units=[SERVICE], by_address=True,
                      note="If none of the chosen networks has an address, SSH can only be used from this machine.")
