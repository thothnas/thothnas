#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""System › Notifications: where notifications go (modules/notify.py does the
sending), which ones are sent and when, and the checks that watch for
trouble: full filesystems, RAID, ZFS and btrfs errors, failed services,
sensors over their limit, updates, failed jobs and the system starting.

Two optional features go with it. "smart" runs smartd, which watches the
disks' health and runs self-tests; it hands its warnings to bin/tn-notify.
"system-mail" (msmtp) passes on the mail programs send to root (cron,
mdadm, apt...) through an email channel, so it isn't lost on the system.
"""

import json
import os
import re
import shutil
import signal
import subprocess
import time

import psutil
from flask import Blueprint, jsonify, render_template, request

from auth import admin_required, is_admin, login_required
from db import get_db, get_setting, set_setting, update_row
from features import Feature, feature_status, is_installed, register, unavailable_reason
from i18n import N_, gettext as _
from restore import register_apply
from modules import notify, roles, svc

notifications_bp = Blueprint("notifications", __name__)

PREFIX = notify.PREFIX
DEFAULTS = {"space_warn": "85", "space_crit": "95", "smart_short": "weekly", "smart_long": "monthly",
            "smart_temp": "55", "sysmail_channel": "0"}
BIN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
TN_NOTIFY = os.path.join(BIN_DIR, "tn-notify")
HEADER = "# Written by ThothNAS - do not edit, changes will be overwritten\n"

SMARTD_CONF = "/etc/smartd.conf"
SMARTD_SERVICE = "smartmontools"
SMARTD_DROPIN = "/etc/systemd/system/{}.service.d/thothnas.conf"
# smartd's unit skips virtual machines, and smartd quits when it finds no
# disk that reports SMART. Disks passed through to a VM do report, and a
# quit counts as a failed service, so it runs anyway and waits.
SMARTD_OVERRIDE = """# Written by ThothNAS - do not edit, changes will be overwritten
[Unit]
ConditionVirtualization=

[Service]
ExecStart=
ExecStart=/usr/sbin/smartd -n -q never $smartd_opts
"""
BEGIN = "# --- ThothNAS: disk health checks (set on the Notifications page) ---"
END = "# --- end of ThothNAS ---"
SMART_SHORT = {"off": "", "daily": "S/../.././02", "weekly": "S/../../7/02"}
SMART_LONG = {"off": "", "monthly": "L/../01/./03", "weekly": "L/../../6/03"}

MSMTPRC = "/etc/msmtprc"
ALIASES = "/etc/thothnas/msmtp-aliases"
# Mail servers msmtp-mta would replace
OTHER_MTAS = ("postfix", "exim4-daemon-light", "exim4-daemon-heavy", "nullmailer", "dma", "opensmtpd",
              "sendmail-bin", "courier-mta", "ssmtp", "esmtp-run", "msmtp-mta")

# Filesystems that never fill up in a way worth telling anyone about
SKIP_FS = {"squashfs", "iso9660", "udf", "tmpfs", "devtmpfs", "overlay", "ramfs", "efivarfs", "fuse.lxcfs",
           "fuse.snapfuse", "nsfs", "autofs"}


def _settings() -> dict:
    return svc.settings(PREFIX, DEFAULTS)


def _post_install_vars():
    return {"apply_cmd": TN_NOTIFY}


FEATURE_SMART = register(Feature(
    id="smart", name=N_("Disk health monitoring"), section=N_("System"), icon="fa fa-heart-pulse",
    description=N_("Watch the disks' SMART health, run regular self-tests and send a notification when a disk "
                   "starts to fail."),
    packages=["smartmontools"],
    daemons=[SMARTD_SERVICE],
    # smartmontools recommends a mail program
    install_recommends=False,
    host_only=N_("the disks themselves, which belong to the host"),
    lives_on=N_("System › Notifications"),
    post_install="notifications/apply.yml",
    post_uninstall="notifications/smart_removed.yml",
    hook_vars=_post_install_vars,
))


def _local_only(pkg) -> bool:
    """Whether a mail server only delivers on this system, as Debian sets up
    exim4 by default: then nothing is lost when msmtp replaces it."""
    try:
        if pkg.startswith("exim4"):
            with open("/etc/exim4/update-exim4.conf.conf") as f:
                return re.search(r"^dc_eximconfig_configtype\s*=\s*'?local'?\s*$", f.read(), re.M) is not None
        if pkg == "postfix":
            with open("/etc/postfix/main.cf") as f:
                return re.search(r"^default_transport\s*=\s*error\b", f.read(), re.M) is not None
    except OSError:
        pass
    return False


def _other_mta() -> str:
    """A mail server msmtp-mta would replace and that sends mail elsewhere."""
    r = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\n", *OTHER_MTAS],
                       capture_output=True, text=True)
    found = [ln.split("\t")[0] for ln in r.stdout.splitlines() if "\tii" in ln]
    return next((p for p in found if p != "msmtp-mta" and not _local_only(p)), "")


def _sysmail_unavailable() -> str:
    other = _other_mta()
    if other:
        return (f"{other} is installed and already handles the system's mail; set it up to pass root's mail "
                "on, or remove it first. ThothNAS's own email notifications work without this.")
    return ""


# Mail servers with a queue the page can show and empty, found by a program
# that's there only while that server is installed (msmtp keeps no queue)
POSTSUPER = "/usr/sbin/postsuper"
POSTQUEUE = "/usr/sbin/postqueue"
EXIM = "/usr/sbin/exim4"
NULLMAILER_SEND = "/usr/sbin/nullmailer-send"
NULLMAILER_QUEUE = "/var/spool/nullmailer/queue"
# A message in exim -bp's list: age, size, id (1aBcDe-000123-Xy; from 4.97 1aBcDe-0000000123-Xyz0)
EXIM_ID = re.compile(r"^\s*\d+[smhdw]\s+\S+\s+([0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4})\b", re.M)


def _mail_server() -> str:
    for name, path in (("postfix", POSTSUPER), ("exim4", EXIM), ("nullmailer", NULLMAILER_SEND)):
        if os.path.exists(path):
            return name
    return ""


def _nullmailer_queued() -> list:
    try:
        with os.scandir(NULLMAILER_QUEUE) as it:
            return [e.path for e in it if e.is_file(follow_symlinks=False)]
    except OSError:
        return []


def mail_queue() -> dict:
    """The mail server's queue: {"server", "count"}; count is None when the
    server couldn't say (postqueue needs postfix running)."""
    server, count = _mail_server(), None
    if server == "postfix":
        rc, out, _x = svc.capture([POSTQUEUE, "-j"])
        if rc == 0:
            count = sum(1 for ln in out.splitlines() if ln.strip())
    elif server == "exim4":
        rc, out, _x = svc.capture([EXIM, "-bpc"])
        if rc == 0 and out.strip().isdigit():
            count = int(out.strip())
    elif server == "nullmailer":
        count = len(_nullmailer_queued())
    return {"server": server, "count": count}


def clear_mail_queue(write) -> int:
    """Delete every message waiting in the mail server's queue."""
    server = _mail_server()
    if server == "postfix":
        rc, out, err = svc.capture([POSTSUPER, "-d", "ALL"], timeout=600)
        # postsuper says how many it deleted on stderr
        write((out + err).strip() + "\n")
        return rc
    if server == "exim4":
        rc, out, err = svc.capture([EXIM, "-bp"], timeout=600)
        if rc:
            write(err)
            return rc
        ids, failed = EXIM_ID.findall(out), 0
        for i in range(0, len(ids), 200):
            rc, out, err = svc.capture([EXIM, "-Mrm", *ids[i:i + 200]], timeout=600)
            if rc:
                # One being delivered right now is locked; the rest still go
                write(err or out)
                failed = rc
        write(f"Deleted {len(ids)} message{'s' if len(ids) != 1 else ''} from exim4's queue\n")
        return failed
    if server == "nullmailer":
        paths, failed = _nullmailer_queued(), 0
        for p in paths:
            try:
                os.remove(p)
            except OSError as e:
                write(f"{e}\n")
                failed = 1
        write(f"Deleted {len(paths)} message{'s' if len(paths) != 1 else ''} from nullmailer's queue\n")
        return failed
    write("No mail server with a queue is installed.\n")
    return 1


FEATURE_MAIL = register(Feature(
    id="system-mail", name=N_("System mail"), section=N_("System"), icon="fa fa-envelope",
    description=N_("Pass on the email programs send to root (cron, RAID, updates...) through one of your email "
                   "channels."),
    packages=["msmtp", "msmtp-mta", "bsd-mailx"],
    install_recommends=False,
    install_note=N_("A mail server that only delivers mail on this system, as exim4 does on a new Debian install, "
                    "is replaced. Mail it already delivered stays in /var/mail."),
    lives_on=N_("System › Notifications"),
    unavailable=_sysmail_unavailable,
    post_install="notifications/apply.yml",
    hook_vars=_post_install_vars,
))


# --- smartd ---

def smartd_line(s) -> str:
    tests = "|".join(t for t in (SMART_SHORT.get(s["smart_short"], ""), SMART_LONG.get(s["smart_long"], "")) if t)
    temp = int(s["smart_temp"] or 0)
    parts = ["DEVICESCAN", "-d removable", "-a", "-o on", "-S on", "-n standby,q"]
    if tests:
        parts.append(f"-s ({tests})")
    if temp:
        parts.append(f"-W 0,0,{temp}")
    # <nomailer>: smartd runs tn-notify itself instead of mailing
    parts += ["-m <nomailer>", f"-M exec {TN_NOTIFY}"]
    return " ".join(parts)


def write_smartd(write) -> int:
    """Put our DEVICESCAN line at the top of smartd.conf. smartd ignores
    everything after the first DEVICESCAN, so the rest of the file stays as
    it was but has no effect."""
    try:
        with open(SMARTD_CONF) as f:
            text = f.read()
    except FileNotFoundError:
        text = ""
    text = re.sub(rf"{re.escape(BEGIN)}\n.*?{re.escape(END)}\n?", "", text, flags=re.S)
    block = f"{BEGIN}\n{smartd_line(_settings())}\n{END}\n"
    with open(SMARTD_CONF + ".tmp", "w") as f:
        f.write(block + text)
    os.replace(SMARTD_CONF + ".tmp", SMARTD_CONF)
    write(f"Updated {SMARTD_CONF}\n")
    unit = _smartd_unit()
    path = SMARTD_DROPIN.format(unit)
    if _read(path) != SMARTD_OVERRIDE.strip():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(SMARTD_OVERRIDE)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    subprocess.run(["systemctl", "reset-failed", unit], capture_output=True)
    return svc.apply(unit, True, write)


def _smartd_unit() -> str:
    """The unit's real name (smartd.service is an alias), since drop-ins go by it."""
    r = subprocess.run(["systemctl", "show", "-p", "Id", "--value", "smartd.service"], capture_output=True, text=True)
    unit = r.stdout.strip()
    return unit[:-len(".service")] if unit.endswith(".service") and unit != "smartd.service" else SMARTD_SERVICE


# --- System mail (msmtp) ---

def _quote(v) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_sysmail(write) -> int:
    """msmtp's configuration from the chosen email channel, or none."""
    ch = notify.channel(int(_settings()["sysmail_channel"] or 0))
    if not ch or ch["kind"] != "email":
        for path in (MSMTPRC, ALIASES):
            try:
                with open(path) as f:
                    ours = f.read().startswith(HEADER)
                if ours:
                    os.remove(path)
                    write(f"Removed {path}\n")
            except OSError:
                pass
        write("System mail is off: mail to root stays on this system.\n")
        return 0
    c = ch["config"]
    sender = c.get("sender") or c.get("username")
    sec = c.get("security", "starttls")
    lines = [HEADER.rstrip(), f"# From the email channel \"{ch['name']}\" (System › Notifications)", "defaults",
             f"auth {'on' if c.get('username') else 'off'}", f"tls {'off' if sec == 'none' else 'on'}",
             f"tls_starttls {'on' if sec == 'starttls' else 'off'}",
             "tls_trust_file /etc/ssl/certs/ca-certificates.crt", "syslog LOG_MAIL", f"aliases {ALIASES}",
             # Mail servers often refuse a From: they don't know, such as root@this-nas
             "set_from_header on", "allow_from_override off", "",
             "account thothnas", f"host {c['host']}", f"port {c['port']}", f"from {sender}"]
    if c.get("username"):
        lines += [f"user {_quote(c['username'])}", f"password {_quote(c.get('password') or '')}"]
    lines += ["", "account default : thothnas", ""]
    os.makedirs(os.path.dirname(ALIASES), exist_ok=True)
    with open(ALIASES + ".tmp", "w") as f:
        f.write(f"{HEADER}root: {c['to']}\ndefault: {c['to']}\n")
    os.chmod(ALIASES + ".tmp", 0o644)
    os.replace(ALIASES + ".tmp", ALIASES)
    # It holds the password, so only root (and msmtp's group, when msmtp is
    # set up to run as it) can read it
    fd = os.open(MSMTPRC + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines))
    try:
        import grp
        gid = grp.getgrnam("msmtp").gr_gid
        if os.stat("/usr/bin/msmtp").st_mode & 0o2000:
            os.chown(MSMTPRC + ".tmp", 0, gid)
            os.chmod(MSMTPRC + ".tmp", 0o640)
    except (KeyError, OSError):
        pass
    os.replace(MSMTPRC + ".tmp", MSMTPRC)
    write(f"Updated {MSMTPRC}: mail to root goes to {c['to']} through {c['host']}\n")
    return 0


def apply(write) -> int:
    """Write the files of whichever of the two features is installed."""
    rc = 0
    if is_installed("smart"):
        rc |= write_smartd(write)
    if is_installed("system-mail"):
        rc |= write_sysmail(write)
    return rc


# --- Checks ---

def _alerting(key) -> bool:
    with get_db() as conn:
        return conn.execute("SELECT 1 FROM notify_state WHERE key = ?", (key,)).fetchone() is not None


def _known(prefix) -> set:
    with get_db() as conn:
        return {r[0] for r in conn.execute("SELECT key FROM notify_state WHERE key LIKE ?", (prefix + "%",))}


def _forget_gone(prefix, seen):
    """Problems with something that's gone (unmounted, deleted) end quietly."""
    gone = _known(prefix) - seen
    if gone:
        with get_db() as conn:
            conn.executemany("DELETE FROM notify_state WHERE key = ?", [(k,) for k in gone])


def _snapshot_hint(mountpoint, fstype) -> str:
    """Snapshots keep deleted files' space taken, which Clean up can't see."""
    page = {"btrfs": "Storage › Btrfs", "zfs": "Storage › ZFS", "bcachefs": "Storage › bcachefs"}.get(fstype)
    if not page:
        return ""
    d = os.path.join(mountpoint, ".zfs", "snapshot") if fstype == "zfs" else os.path.join(mountpoint, ".snapshots")
    try:
        if not os.listdir(d):
            return ""
    except OSError:
        return ""
    return (f" It has snapshots, which keep the space of files deleted since they were taken: "
            f"delete old ones on {page}, or give its snapshot jobs a free space limit.")


def check_space():
    s = _settings()
    warn, crit = int(s["space_warn"] or 0), int(s["space_crit"] or 0)
    seen, devices = set(), set()
    for p in psutil.disk_partitions(all=False):
        if p.fstype in SKIP_FS or "ro" in p.opts.split(",") or p.device in devices:
            continue
        devices.add(p.device)
        try:
            u = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        if not u.total:
            continue
        key = f"space:{p.mountpoint}"
        seen.add(key)
        pct = u.percent
        free = f"{u.free / 1e9:.1f} GB free of {u.total / 1e9:.1f} GB"
        body = f"{free} on {p.device} ({p.fstype}). The Files page, Clean up tab, shows what could go."
        problem = None
        if (crit and pct >= crit) or (warn and pct >= warn):
            body += _snapshot_hint(p.mountpoint, p.fstype)
        if crit and pct >= crit:
            problem = ("error", f"{p.mountpoint} is {pct:.0f}% full", body)
        elif warn and pct >= warn:
            problem = ("warning", f"{p.mountpoint} is {pct:.0f}% full", body)
        elif _alerting(key) and warn and pct > warn - 2:
            # Not back to normal until it's clearly under the limit, so it doesn't flap
            continue
        notify.alert(key, "space", problem, f"{p.mountpoint} has space again ({pct:.0f}% full)", free)
    _forget_gone("space:", seen)


def _read(path, default=""):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


def check_raid():
    seen = set()
    mdstat = _read("/proc/mdstat")
    for md in sorted(os.listdir("/sys/block")) if os.path.isdir("/sys/block") else []:
        base = f"/sys/block/{md}/md"
        if not md.startswith("md") or not os.path.isdir(base):
            continue
        state = _read(f"{base}/array_state")
        if state in ("", "clear", "inactive"):
            continue
        key = f"raid:{md}"
        seen.add(key)
        try:
            missing = int(_read(f"{base}/degraded", "0") or 0)
        except ValueError:
            missing = 0
        action = _read(f"{base}/sync_action")
        problem = None
        if missing:
            # sync_completed is "done / total" in sectors
            done = re.match(r"(\d+) / (\d+)", _read(f"{base}/sync_completed"))
            pct = f", {int(done.group(1)) * 100 // max(1, int(done.group(2)))}% done" if done else ""
            note = f"It's rebuilding onto a new disk{pct}." if action == "recover" else \
                "Replace the failed disk on the RAID page."
            problem = ("error", f"RAID array {md} is missing {missing} disk{'s' if missing > 1 else ''}",
                       f"{note}\n\n{mdstat}")
        notify.alert(key, "raid", problem, f"RAID array {md} is complete again", mdstat)
    _forget_gone("raid:", seen)


def check_zfs():
    if not shutil.which("zpool"):
        return
    r = subprocess.run(["zpool", "list", "-H", "-o", "name,health"], capture_output=True, text=True, timeout=60)
    seen = set()
    for line in r.stdout.splitlines():
        try:
            name, health = line.split("\t")
        except ValueError:
            continue
        key = f"zfs:{name}"
        seen.add(key)
        st = subprocess.run(["zpool", "status", "-x", name], capture_output=True, text=True, timeout=60)
        out = st.stdout.strip()
        problem = None
        if health != "ONLINE":
            problem = ("error", f"ZFS pool {name} is {health.lower()}", out)
        elif "is healthy" not in out:
            problem = ("warning", f"ZFS pool {name} has errors", out)
        notify.alert(key, "zfs", problem, f"ZFS pool {name} is healthy again")
    _forget_gone("zfs:", seen)


def check_btrfs():
    if not shutil.which("btrfs"):
        return
    seen, devices = set(), set()
    for p in psutil.disk_partitions(all=True):
        if p.fstype != "btrfs" or p.device in devices:
            continue
        devices.add(p.device)
        key = f"btrfs:{p.device}"
        seen.add(key)
        r = subprocess.run(["btrfs", "device", "stats", "--check", p.mountpoint], capture_output=True, text=True,
                           timeout=60)
        problem = None
        if r.returncode & 64:
            bad = "\n".join(ln for ln in r.stdout.splitlines() if not ln.rstrip().endswith(" 0"))
            problem = ("error", f"btrfs on {p.device} ({p.mountpoint}) has disk errors",
                       f"{bad}\n\nThe counts only go up. Once the cause is fixed, reset them with:\n"
                       f"btrfs device stats -z {p.mountpoint}")
        notify.alert(key, "btrfs", problem, f"btrfs on {p.device} has no errors counted any more")
    _forget_gone("btrfs:", seen)


def check_services():
    r = subprocess.run(["systemctl", "list-units", "--state=failed", "--type=service", "--plain", "--no-legend"],
                       capture_output=True, text=True, timeout=60)
    seen = set()
    for line in r.stdout.splitlines():
        unit = line.split()[0] if line.split() else ""
        if not unit.endswith(".service"):
            continue
        key = f"service:{unit}"
        seen.add(key)
        if not _alerting(key):
            st = subprocess.run(["systemctl", "status", "--no-pager", "-n", "20", unit], capture_output=True,
                                text=True, timeout=30, errors="replace")
            notify.alert(key, "service", ("error", f"The service {unit} failed", st.stdout))
    for key in _known("service:") - seen:
        notify.alert(key, "service", None, f"The service {key.split(':', 1)[1]} is no longer failed")


def check_temperatures():
    from modules import tempmon
    now = time.time()
    seen = set()
    for s in tempmon.latest():
        if s.get("alert_above") is None or s.get("value") is None or now - (s.get("ts") or 0) > 600:
            continue
        key = f"temperature:{s['id']}"
        seen.add(key)
        limit, value, unit = s["alert_above"], s["value"], s["unit"]
        show = lambda v: f"{v:g} {unit}"
        if value > limit:
            notify.alert(key, "temperature", ("warning", f"{s['name']} is at {show(value)}",
                                              f"Its limit is {show(limit)}."))
        elif value <= limit - max(2, abs(limit) * 0.03):
            notify.alert(key, "temperature", None, f"{s['name']} is back under its limit ({show(value)})")
    _forget_gone("temperature:", seen)


def check_errors():
    """New entries on the Errors page: failed tasks and crashes. (Failed
    scheduled jobs are sent by jobrunner.py, which knows whether the job
    already said so.) A repeat merged into an earlier entry was already sent."""
    last = get_setting(PREFIX + "error_last")
    with get_db() as conn:
        top = conn.execute("SELECT COALESCE(MAX(id), 0) FROM error_log").fetchone()[0]
        if last is None or int(last) > top:
            # Starting out (or the log was emptied, as by a restore): what's there is old news
            set_setting(PREFIX + "error_last", top)
            return
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM error_log WHERE id > ? AND source IN ('task', 'crash') ORDER BY id", (int(last),))]
    set_setting(PREFIX + "error_last", top)
    for r in rows:
        if r["count"] == 1:
            notify.send("error", f"{r['title']}: {r['message']}", r["detail"], level="error")


def check_updates():
    if not shutil.which("apt"):
        return
    from modules import dietpi
    from modules.updates import APT_ENV, _parse_upgradable
    r = subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=120, env=APT_ENV)
    pkgs = _parse_upgradable(r.stdout)
    names = {p["name"] for p in pkgs}
    # DietPi's own updates aren't packages. A version counts once, so the next one is told too
    own = dietpi.state()
    version = own.get("available")
    if version:
        names.add(f"DietPi {version}")
    elif own.get("fixes"):
        names.add(f"DietPi {own['version']} fixes")
    try:
        seen = set(json.loads(get_setting(PREFIX + "updates_seen") or "[]"))
    except ValueError:
        seen = set()
    new = names - seen
    set_setting(PREFIX + "updates_seen", json.dumps(sorted(names)))
    if not new:
        return
    # repo is the suites, such as trixie-security,trixie
    security = [p for p in pkgs if "security" in p["repo"]]
    lines = [f"{p['name']}  {p['old_version']} → {p['new_version']}" + ("  (security)" if p in security else "")
             for p in pkgs]
    if version:
        lines.insert(0, f"DietPi  {own['version']} → {version}")
    elif own.get("fixes"):
        lines.insert(0, f"DietPi  {own['version']}: small fixes")
    subject = f"{len(lines)} update{'s' if len(lines) != 1 else ''} available" + \
        (f", {len(security)} for security" if security else "")
    notify.send("updates", subject, "Install them on the Updates page.\n\n" + "\n".join(lines),
                level="warning" if security else "info")


RESTART_GRACE = 26 * 3600


def check_restart():
    """An update waits for a restart. When automatic updates restart the
    system by themselves, give them a night to do it first. The time is when
    this boot first saw the flag: packages touch it again with each update."""
    rb = svc.restart_needed()
    if not rb["needed"]:
        notify.alert("restart", "restart")
        return
    boot = _boot_id()
    seen = (get_setting(PREFIX + "restart_seen") or "").split()
    if len(seen) != 2 or seen[0] != boot or not seen[1].isdigit():
        seen = [boot, str(int(time.time()))]
        set_setting(PREFIX + "restart_seen", " ".join(seen))
    if time.time() - int(seen[1]) < RESTART_GRACE:
        try:
            from modules.autoupdate import restarts_itself
            if restarts_itself():
                return
        except Exception:
            pass
    what = f" ({', '.join(rb['packages'])})" if rb["packages"] else ""
    notify.alert("restart", "restart", (
        "warning", "The system needs a restart to finish updating",
        f"Some updates{what} only take effect after a restart. When nobody is using the "
        "NAS, sign in to ThothNAS and choose Reboot from the power icon in the top bar."))


# --- Start and stop ---

def _boot_id() -> str:
    return _read("/proc/sys/kernel/random/boot_id")


def boot_check():
    """Called once when the server starts: tell whether the system came up
    after a clean shutdown or after a power cut or crash. A clean stop of
    ThothNAS (SIGTERM, as at shutdown) records the boot it ran in."""
    boot = _boot_id()
    prev, clean = get_setting(PREFIX + "boot_id"), get_setting(PREFIX + "clean_stop")
    set_setting(PREFIX + "boot_id", boot)
    if prev and boot and prev != boot:
        up = _read("/proc/uptime", "0").split()[0]
        since = f"It has been up for {float(up) / 60:.0f} minutes."
        if clean == prev:
            notify.send("boot", "The system started", since, level="info")
        else:
            notify.send("boot", "The system started after an unexpected stop",
                        "It wasn't shut down properly: a power cut, a crash or a hard reset. " + since,
                        level="warning")

    def stopped(signum, frame):
        try:
            set_setting(PREFIX + "clean_stop", boot)
        finally:
            raise SystemExit(0)
    signal.signal(signal.SIGTERM, stopped)


notify.register_check("errors", check_errors, 60)
notify.register_check("temperatures", check_temperatures, 60)
notify.register_check("space", check_space, 300)
notify.register_check("raid", check_raid, 300)
notify.register_check("zfs", check_zfs, 300)
notify.register_check("btrfs", check_btrfs, 600)
notify.register_check("services", check_services, 300)
notify.register_check("updates", check_updates, 6 * 3600)
notify.register_check("restart", check_restart, 600)


# --- Routes ---

def _masked(ch) -> dict:
    secret = notify.KINDS.get(ch["kind"], {}).get("secret", ())
    cfg = {k: ("" if k in secret else v) for k, v in ch["config"].items()}
    return {**ch, "config": cfg, "secrets_set": [k for k in secret if ch["config"].get(k)]}


def _messages(limit=200) -> list:
    with get_db() as conn:
        rows = conn.execute(f"""
            SELECT m.id, m.ts, m.event, m.level, m.subject, m.mode, m.digest_id,
                   SUM(d.state = 'sent') AS sent, SUM(d.state = 'failed') AS failed,
                   SUM(d.state IN ('pending', 'sending')) AS waiting, SUM(d.state = 'discarded') AS discarded,
                   COUNT(d.id) AS deliveries,
                   MAX(CASE WHEN d.state != 'sent' THEN d.last_error END) AS error,
                   MIN(CASE WHEN d.state = 'pending' THEN d.next_try END) AS next_try
            FROM notify_messages m LEFT JOIN notify_deliveries d ON d.message_id = m.id
            GROUP BY m.id ORDER BY m.id DESC LIMIT {int(limit)}""").fetchall()
    return [dict(r) for r in rows]


def _feature_info(f) -> dict:
    return {"id": f.id, "name": f.name, "state": feature_status(f)["state"], "usable": is_installed(f.id),
            "unavailable": unavailable_reason(f)}


@notifications_bp.route("/")
@login_required
def index():
    events = {k: (_(g) if g not in ("ThothNAS", "Docker") else g, _(n), _(d), m) for k, (g, n, d, m) in notify.EVENTS.items()}
    return render_template("notifications/index.html", events=events, kinds=notify.translated_kinds(),
                           weekdays=[_(d) for d in notify.WEEKDAYS])


@notifications_bp.route("/api/state")
@login_required
def state():
    s = notify.settings()
    with get_db() as conn:
        held = {r["mode"]: r["n"] for r in conn.execute(
            "SELECT mode, COUNT(*) AS n FROM notify_messages WHERE mode IN ('daily', 'weekly') "
            "AND digest_id IS NULL GROUP BY mode")}
        problems = [dict(r) for r in conn.execute("SELECT * FROM notify_state ORDER BY since")]
        # Still to be sent, or failed and so sent again by "Retry failed"
        backlog = conn.execute("SELECT COUNT(DISTINCT message_id) FROM notify_deliveries "
                               "WHERE state IN ('pending', 'failed')").fetchone()[0]
    # Someone with a role (modules/roles.py) sees what was sent and the problems
    # going on, not where messages go (an ntfy topic or a webhook address is a
    # secret of its own) nor delivery errors (servers' replies)
    admin = is_admin()
    channels = [_masked(c) for c in notify.channels()] if admin else []
    messages = _messages() if admin else roles.hide(_messages(), "error")
    return jsonify({
        "backlog": backlog,
        "settings": s, "checks": _settings(), "channels": channels,
        "modes": {e: s[f"mode_{e}"] for e in notify.EVENTS}, "held": held, "problems": problems,
        "messages": messages, "smart": {**_feature_info(FEATURE_SMART), "active": svc.active("smartd")},
        "sysmail": _feature_info(FEATURE_MAIL),
    })


def _int(d, key, lo, hi, what):
    try:
        v = int(d.get(key))
    except (TypeError, ValueError):
        raise ValueError(_("%(what)s must be a whole number", what=_(what)))
    if not lo <= v <= hi:
        raise ValueError(_("%(what)s must be %(low)s to %(high)s", what=_(what), low=lo, high=hi))
    return str(v)


@notifications_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    modes = d.get("modes") or {}
    if not isinstance(modes, dict) or any(e not in notify.EVENTS or m not in notify.MODES for e, m in modes.items()):
        return jsonify({"error": _("unknown notification or choice")}), 400
    try:
        values = {f"mode_{e}": m for e, m in modes.items()}
        if "daily_hour" in d:
            values["daily_hour"] = _int(d, "daily_hour", 0, 23, N_("the hour"))
        if "weekly_day" in d:
            values["weekly_day"] = _int(d, "weekly_day", 0, 6, N_("the day"))
        if "repeat_hours" in d:
            values["repeat_hours"] = _int(d, "repeat_hours", 0, 24 * 30, N_("the reminder interval"))
        if "space_warn" in d:
            values["space_warn"] = _int(d, "space_warn", 0, 100, N_("the warning limit"))
        if "space_crit" in d:
            values["space_crit"] = _int(d, "space_crit", 0, 100, N_("the urgent limit"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    warn, crit = int(values.get("space_warn", _settings()["space_warn"])), int(values.get("space_crit", _settings()["space_crit"]))
    if warn and crit and crit < warn:
        return jsonify({"error": _("the urgent limit can't be below the warning limit")}), 400
    svc.save_settings(PREFIX, values)
    return jsonify({"ok": True})


def _channel_values(d, old=None) -> dict:
    kind = old["kind"] if old else str(d.get("kind", ""))
    if kind not in notify.KINDS:
        raise ValueError(_("choose what kind of channel"))
    name = " ".join(str(d.get("name", "")).split())[:80]
    if not name:
        raise ValueError(_("give the channel a name"))
    level = d.get("level", "info")
    if level not in notify.LEVELS:
        raise ValueError(_("unknown level"))
    cfg = d.get("config") if isinstance(d.get("config"), dict) else {}
    if old:
        # Secrets aren't sent to the page; left empty, they stay as they were
        for k in notify.KINDS[kind]["secret"]:
            if not str(cfg.get(k) or "").strip():
                cfg[k] = old["config"].get(k, "")
    return {"name": name, "kind": kind, "level": level, "enabled": 1 if svc.flag(d.get("enabled", True)) else 0,
            "config": json.dumps(notify.check_config(kind, cfg))}


def _sysmail_changed(channel_id=None):
    """Keep msmtp's configuration in step with the email channel it uses."""
    if is_installed("system-mail") and (channel_id is None or int(_settings()["sysmail_channel"] or 0) == channel_id):
        write_sysmail(lambda t: None)


@notifications_bp.route("/api/channels", methods=["POST"])
@notifications_bp.route("/api/channels/<int:channel_id>", methods=["PUT"])
@login_required
def save_channel(channel_id=None):
    old = notify.channel(channel_id) if channel_id else None
    if channel_id and not old:
        return jsonify({"error": _("no such channel")}), 404
    try:
        v = _channel_values(request.get_json(silent=True) or {}, old)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with get_db() as conn:
        if channel_id:
            update_row(conn, "notify_channels", channel_id, v)
        else:
            channel_id = conn.execute(f"INSERT INTO notify_channels ({', '.join(v)}) VALUES "
                                      f"({', '.join('?' for _x in v)})", list(v.values())).lastrowid
    _sysmail_changed(channel_id)
    return jsonify({"ok": True, "id": channel_id})


@notifications_bp.route("/api/channels/<int:channel_id>", methods=["DELETE"])
@login_required
def delete_channel(channel_id):
    with get_db() as conn:
        conn.execute("DELETE FROM notify_channels WHERE id = ?", (channel_id,))
        conn.execute("UPDATE notify_deliveries SET state = 'failed', last_error = 'the channel was deleted' "
                     "WHERE channel_id = ? AND state IN ('pending', 'sending')", (channel_id,))
    if int(_settings()["sysmail_channel"] or 0) == channel_id:
        svc.save_settings(PREFIX, {"sysmail_channel": "0"})
        _sysmail_changed()
    return jsonify({"ok": True})


@notifications_bp.route("/api/channels/<int:channel_id>/test", methods=["POST"])
@login_required
def test_channel(channel_id):
    """Sent straight away rather than queued, so the page can say what went wrong."""
    ch = notify.channel(channel_id)
    if not ch:
        return jsonify({"error": _("no such channel")}), 404
    body = (f"This is a test from ThothNAS on {notify.host()}. If you can read it, notifications to "
            f"\"{ch['name']}\" work.")
    try:
        notify.deliver_to(ch, notify.title_for("Test notification"), body, "info", notify.TEST_EVENT)
    except Exception as e:
        return jsonify({"error": _("%(channel)s: %(error)s", channel=ch["name"], error=e)}), 400
    return jsonify({"ok": True})


@notifications_bp.route("/api/test", methods=["POST"])
@login_required
def test_all():
    if not notify.channels(enabled_only=True):
        return jsonify({"error": _("add a channel first")}), 400
    notify.send(notify.TEST_EVENT, "Test notification",
                f"This is a test from ThothNAS on {notify.host()}, sent to every channel.", level="error")
    return jsonify({"ok": True})


@notifications_bp.route("/api/checks", methods=["POST"])
@login_required
def check_now():
    """Run the checks now instead of waiting for their turn; the updates
    checks (packages and Docker images) too only when asked, since they're
    slow and change rarely."""
    slow = (request.get_json(silent=True) or {}).get("updates")
    names = [n for n in notify.CHECKS if n not in ("updates", "images") or slow]
    errors = {n: e for n in names if (e := notify.run_check(n))}
    with get_db() as conn:
        problems = [dict(r) for r in conn.execute("SELECT * FROM notify_state ORDER BY since")]
    return jsonify({"ok": True, "errors": errors, "problems": problems})


@notifications_bp.route("/api/summary/<how>", methods=["POST"])
@login_required
def summary_now(how):
    if how not in ("daily", "weekly"):
        return jsonify({"error": _("daily or weekly")}), 400
    notify.send_summary_now(how)
    return jsonify({"ok": True})


@notifications_bp.route("/api/messages/<int:message_id>")
@login_required
@admin_required
def get_message(message_id):
    with get_db() as conn:
        m = conn.execute("SELECT * FROM notify_messages WHERE id = ?", (message_id,)).fetchone()
        if not m:
            return jsonify({"error": _("no such notification")}), 404
        deliveries = [dict(r) for r in conn.execute(
            "SELECT d.*, c.name AS channel FROM notify_deliveries d LEFT JOIN notify_channels c ON c.id = d.channel_id "
            "WHERE d.message_id = ? ORDER BY d.id", (message_id,))]
        items = [dict(r) for r in conn.execute(
            "SELECT id, ts, level, subject FROM notify_messages WHERE digest_id = ? ORDER BY id", (message_id,))]
    m = dict(m)
    if m["html"]:
        m["body"] = notify.strip_html(m["body"])
    return jsonify({**m, "deliveries": deliveries, "items": items})


@notifications_bp.route("/api/retry", methods=["POST"])
@notifications_bp.route("/api/messages/<int:message_id>/retry", methods=["POST"])
@login_required
def retry(message_id=None):
    notify.retry(message_id)
    return jsonify({"ok": True})


@notifications_bp.route("/api/discard", methods=["POST"])
@notifications_bp.route("/api/messages/<int:message_id>/discard", methods=["POST"])
@login_required
def discard(message_id=None):
    return jsonify({"ok": True, "discarded": notify.discard(message_id)})


@notifications_bp.route("/api/messages", methods=["DELETE"])
@login_required
def clear_messages():
    """Clears the history; what's waiting for a summary stays."""
    with get_db() as conn:
        conn.execute("DELETE FROM notify_messages WHERE NOT (mode IN ('daily', 'weekly') AND digest_id IS NULL) "
                     "AND id NOT IN (SELECT message_id FROM notify_deliveries WHERE state IN ('pending', 'sending'))")
        conn.execute("DELETE FROM notify_deliveries WHERE message_id NOT IN (SELECT id FROM notify_messages)")
    return jsonify({"ok": True})


@notifications_bp.route("/api/smart", methods=["PUT"])
@login_required
def put_smart():
    d = request.get_json(silent=True) or {}
    if d.get("smart_short") not in SMART_SHORT or d.get("smart_long") not in SMART_LONG:
        return jsonify({"error": _("unknown test schedule")}), 400
    try:
        temp = _int(d, "smart_temp", 0, 90, N_("the temperature limit"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    svc.save_settings(PREFIX, {"smart_short": d["smart_short"], "smart_long": d["smart_long"], "smart_temp": temp})
    if not is_installed("smart"):
        return jsonify({"ok": True})
    from tasks import start_task, task_response
    return task_response(start_task("Disk health monitoring", lambda task: write_smartd(task.write)))


@notifications_bp.route("/api/sysmail", methods=["PUT"])
@login_required
def put_sysmail():
    d = request.get_json(silent=True) or {}
    try:
        channel_id = int(d.get("channel") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": _("choose an email channel")}), 400
    if channel_id:
        ch = notify.channel(channel_id)
        if not ch or ch["kind"] != "email":
            return jsonify({"error": _("choose an email channel")}), 400
    if not is_installed("system-mail"):
        return jsonify({"error": _("install System mail first")}), 409
    svc.save_settings(PREFIX, {"sysmail_channel": str(channel_id)})
    out = []
    write_sysmail(out.append)
    return jsonify({"ok": True, "output": "".join(out)})


@notifications_bp.route("/api/sysmail/test", methods=["POST"])
@login_required
def test_sysmail():
    """Mail root the way other programs do, and show what msmtp said."""
    if not is_installed("system-mail"):
        return jsonify({"error": _("install System mail first")}), 409
    try:
        r = subprocess.run(["mail", "-s", f"Test of the system mail on {notify.host()}", "root"],
                           input="Programs on this system that email root now reach you.\n",
                           capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return jsonify({"error": _("the mail server didn't answer within a minute")}), 400
    if r.returncode:
        log = subprocess.run(["journalctl", "--no-pager", "-n", "5", "-t", "msmtp"], capture_output=True, text=True)
        msg = (r.stderr.strip() or log.stdout.strip() or _("mail exited with %(rc)s", rc=r.returncode)).splitlines()[-1]
        return jsonify({"error": msg}), 400
    return jsonify({"ok": True})


@notifications_bp.route("/api/mailqueue")
@login_required
@admin_required
def get_mail_queue():
    return jsonify(mail_queue())


@notifications_bp.route("/api/mailqueue", methods=["DELETE"])
@login_required
def delete_mail_queue():
    if not _mail_server():
        return jsonify({"error": _("no mail server with a queue is installed")}), 404
    from tasks import start_task, task_response
    return task_response(start_task("Delete the mail server's queue", lambda task: clear_mail_queue(task.write)))


# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(write)


register_apply("notifications", restore_apply, "services")
