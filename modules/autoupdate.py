#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Updates › Automatic: unattended-upgrades. Whether updates are installed
(or only downloaded) on their own, when, from which package sources, which
packages are left alone, cleaning up and restarting afterwards, and what
each run did.

Until the page is saved the system's own settings apply, and the page shows
them. Saving writes one apt.conf.d file that comes after the package's own
(so it wins, and #clear replaces the package's lists) and a drop-in for the
apt-daily-upgrade timer, which is what starts unattended-upgrade.
"""

import fnmatch
import glob
import gzip
import json
import os
import re
import tempfile
import time

from flask import Blueprint, jsonify, request

from auth import login_required
from db import get_setting, set_setting
from features import Feature, guard_blueprint, register
from i18n import N_, gettext as _
from modules import notify, svc
from restore import WriteTask, register_apply
from tasks import run_command, start_task, task_response

autoupdate_bp = Blueprint("autoupdate", __name__)

PREFIX = "autoupdate_"
# mode "" means ThothNAS hasn't written anything yet: the system's settings apply
DEFAULTS = {"mode": "", "frequency": "daily", "day": "Sun", "time": "06:00", "sources": "default",
            "patterns": "[]", "blacklist": "", "remove_unused": "1", "reboot": "never",
            "reboot_time": "04:00", "reboot_users": "1"}
MODES = ("install", "download", "off")
SOURCES = ("default", "security", "chosen")
REBOOTS = ("never", "time", "now")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
# A package name, or the start of one followed by *
BLOCK_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}\*?$")
# One key=value of an origin pattern; no commas, quotes or semicolons, which
# would end the value in the pattern or in apt.conf
PATTERN_KEYS = ("origin", "label", "codename", "archive", "suite", "component", "site")
VALUE_RE = r"(?:[A-Za-z0-9 ._+:/~*-]|\$\{distro_(?:codename|id)\})+"
PATTERN_RE = re.compile(rf"^(?:{'|'.join(PATTERN_KEYS)})={VALUE_RE}(?:,(?:{'|'.join(PATTERN_KEYS)})={VALUE_RE})*$")

CONF = "/etc/apt/apt.conf.d/90thothnas-unattended-upgrades"
TIMER = "apt-daily-upgrade.timer"
TIMER_DROPIN = f"/etc/systemd/system/{TIMER}.d/thothnas.conf"
LOG = "/var/log/unattended-upgrades/unattended-upgrades.log"
# unattended-upgrade holds it while it runs; a second one started then just exits
RUN_LOCK = "/var/run/unattended-upgrades.lock"
WAIT = 3600
ENV = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive",
       "PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin"}

FEATURE = register(Feature(
    id="unattended-upgrades", name=N_("Automatic updates"), section=N_("System"), icon="fa fa-shield-halved",
    description=N_("Install security fixes and other updates on a schedule, without anyone clicking Upgrade."),
    packages=["unattended-upgrades"],
    lives_on=N_("Updates › Automatic"),
    post_uninstall="updates/autoupdate_removed.yml",
))
guard_blueprint(autoupdate_bp, FEATURE.id)


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def _run(*cmd, timeout=30, env=None):
    rc, out, _ = svc.capture(cmd, timeout=timeout, env=env or ENV)
    return rc, out


def _os_release() -> dict:
    out = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                out[k] = v.strip('"')
    except OSError:
        pass
    return out


def _distro():
    """(distro_id, codename) as unattended-upgrades substitutes them."""
    r = _os_release()
    return r.get("ID", "debian").capitalize(), r.get("VERSION_CODENAME", "")


# --- What the system does now ---

def apt_config(without_ours=False) -> dict:
    """apt's merged configuration: {key: value} and {key: [values]} for lists.
    without_ours: as it would be without ThothNAS's file (the package's defaults)."""
    if without_ours and os.path.exists(CONF):
        with tempfile.TemporaryDirectory() as tmp:
            parts = os.path.join(tmp, "parts")
            os.mkdir(parts)
            for name in os.listdir(os.path.dirname(CONF)):
                if name != os.path.basename(CONF):
                    os.symlink(os.path.join(os.path.dirname(CONF), name), os.path.join(parts, name))
            # APT_CONFIG is read before the parts directory, so it can move it
            with open(os.path.join(tmp, "apt.conf"), "w") as f:
                f.write(f'Dir::Etc::Parts "{parts}";\n')
            return _parse_config(_run("apt-config", "dump", env={**ENV, "APT_CONFIG": f.name}))
    return _parse_config(_run("apt-config", "dump"))


def _parse_config(result) -> dict:
    rc, out = result
    conf = {}
    for line in out.splitlines() if rc == 0 else []:
        m = re.match(r'^(\S+?)(::)? "(.*)";$', line)
        if not m:
            continue
        if m.group(2):
            # A list is dumped as 'Key "";' and then 'Key:: "item";' per item
            if not isinstance(conf.get(m.group(1)), list):
                conf[m.group(1)] = []
            conf[m.group(1)].append(m.group(3))
        else:
            conf.setdefault(m.group(1), m.group(3))
    return conf


def _on(v) -> bool:
    return str(v or "").lower() in ("1", "true", "yes", "on")


def _days(v) -> bool:
    """APT::Periodic values are a number of days (or "always"); 0 is off."""
    return bool(v) and v not in ("0", "false")


def _timer_calendar():
    """(day, "HH:MM") of the timer's first calendar entry, day None for every day."""
    _, out = _run("systemctl", "show", TIMER, "-p", "TimersCalendar", "--value")
    m = re.search(r"OnCalendar=(?:(\w{3})(?:\.\.\w{3})?(?:,\S+)? )?\*-\*-\* (\d{1,2})(?:,\S+)?:(\d{2})", out)
    if not m:
        return None, "06:00"
    return (m.group(1) if m.group(1) in DAYS else None), f"{int(m.group(2)):02d}:{m.group(3)}"


def _blocked_names(patterns) -> str:
    """The blacklist's regexes as the page writes them: name$ is that package,
    name alone everything starting with it. Others are kept as written."""
    out = []
    for p in patterns:
        name = p.replace("[.]", ".").replace("[+]", "+")
        out.append(name[:-1] if name.endswith("$") else name + "*")
    return " ".join(out)


def current(conf=None) -> dict:
    """The settings as the system has them, in the page's terms."""
    conf = conf if conf is not None else apt_config()
    mode = ("install" if _days(conf.get("APT::Periodic::Unattended-Upgrade")) else
            "download" if _days(conf.get("APT::Periodic::Download-Upgradeable-Packages")) else "off")
    day, time = _timer_calendar()
    reboot = "never"
    if _on(conf.get("Unattended-Upgrade::Automatic-Reboot")):
        reboot = "now" if conf.get("Unattended-Upgrade::Automatic-Reboot-Time", "now") == "now" else "time"
    rt = conf.get("Unattended-Upgrade::Automatic-Reboot-Time", "")
    return {"mode": mode, "frequency": "weekly" if day else "daily", "day": day or "Sun", "time": time,
            "sources": "default", "patterns": "[]",
            "blacklist": _blocked_names(conf.get("Unattended-Upgrade::Package-Blacklist", [])),
            "remove_unused": "1" if _on(conf.get("Unattended-Upgrade::Remove-Unused-Dependencies")) else "0",
            "reboot": reboot, "reboot_time": rt if TIME_RE.match(rt) else "04:00",
            "reboot_users": "1" if _on(conf.get("Unattended-Upgrade::Automatic-Reboot-WithUsers", "true")) else "0"}


def effective_patterns(conf=None) -> list:
    """The origin patterns unattended-upgrade uses, Allowed-Origins turned into
    the same form."""
    conf = conf if conf is not None else apt_config()
    out = []
    for o in conf.get("Unattended-Upgrade::Allowed-Origins", []):
        origin, _, archive = o.rpartition(":")
        out.append(f"origin={origin},archive={archive}")
    return out + list(conf.get("Unattended-Upgrade::Origins-Pattern", []))


# --- Package sources ---

def sources(timeout=120):
    """The package sources apt knows, one per origin, suite and label, from
    apt-cache policy; None when it fails or runs out of time."""
    rc, out = _run("apt-cache", "policy", timeout=timeout)
    if rc:
        return None
    found, last = {}, None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("release "):
            f = dict(kv.split("=", 1) for kv in line[8:].split(",") if "=" in kv)
            if f.get("a") == "now" or not (f.get("o") or f.get("l")):
                last = None
                continue
            key = (f.get("o", ""), f.get("n") or f.get("a", ""), f.get("l", ""))
            last = found.setdefault(key, {"origin": f.get("o", ""), "codename": f.get("n", ""),
                                          "archive": f.get("a", ""), "label": f.get("l", ""),
                                          "components": [], "site": ""})
            if f.get("c") and f["c"] not in last["components"]:
                last["components"].append(f["c"])
        elif line.startswith("origin ") and last is not None:
            last["site"] = last["site"] or line[7:]
    distro_id, codename = _distro()
    rows = []
    for s in found.values():
        s["pattern"] = source_pattern(s, codename)
        rows.append(s)
    return sorted(rows, key=lambda s: (s["origin"].lower(), s["codename"] or s["archive"], s["label"]))


def source_pattern(s, codename) -> str:
    """The origin pattern for one source, the release name written as
    ${distro_codename} so it carries over to the next release. "" when
    a value can't go into a pattern."""
    parts = []
    if s["origin"]:
        parts.append(f"origin={s['origin']}")
    if s["codename"]:
        n = s["codename"]
        if codename and (n == codename or n.startswith(codename + "-")):
            n = "${distro_codename}" + n[len(codename):]
        parts.append(f"codename={n}")
    elif s["archive"]:
        parts.append(f"archive={s['archive']}")
    if s["label"]:
        parts.append(f"label={s['label']}")
    p = ",".join(parts)
    return p if PATTERN_RE.fullmatch(p) else ""


def matches(pattern, s, distro=None) -> bool:
    """Whether unattended-upgrade would take updates from source s for this
    origin pattern: every key=value given has to match, * as a wildcard."""
    distro_id, codename = distro or _distro()
    have = {"origin": s["origin"], "label": s["label"], "codename": s["codename"], "archive": s["archive"],
            "suite": s["archive"], "site": s["site"], "component": None}
    for part in re.split(r"(?<!\\),", pattern):
        k, _, v = part.partition("=")
        k = {"o": "origin", "l": "label", "n": "codename", "a": "archive", "c": "component"}.get(k, k)
        v = v.replace("${distro_codename}", codename).replace("${distro_id}", distro_id).replace("\\,", ",")
        if k == "component":
            if not any(fnmatch.fnmatchcase(c, v) for c in s["components"]):
                return False
        elif k in ("archive", "suite"):
            # Allowed-Origins' origin:archive takes the release name too
            if not (fnmatch.fnmatchcase(s["archive"], v) or fnmatch.fnmatchcase(s["codename"], v)):
                return False
        elif k not in have or not fnmatch.fnmatchcase(have[k], v):
            return False
    return True


def security_patterns() -> list:
    distro_id, _ = _distro()
    if distro_id == "Ubuntu":
        return ["origin=${distro_id},archive=${distro_codename}-security",
                "origin=UbuntuESMApps,archive=${distro_codename}-apps-security",
                "origin=UbuntuESM,archive=${distro_codename}-infra-security"]
    return ["origin=Debian,codename=${distro_codename}-security,label=Debian-Security"]


def chosen_patterns(s) -> list:
    if s["sources"] == "security":
        return security_patterns()
    if s["sources"] == "chosen":
        try:
            return [p for p in json.loads(s["patterns"]) if isinstance(p, str) and PATTERN_RE.fullmatch(p)]
        except ValueError:
            return []
    return []


# --- Writing the settings ---

def _blacklist_regex(name) -> str:
    """name* -> every package starting with name; name -> that package.
    unattended-upgrade matches these as regexes from the start of the name."""
    base = name[:-1] if name.endswith("*") else name
    base = base.replace(".", "[.]").replace("+", "[+]")
    return base if name.endswith("*") else base + "$"


def _q(v) -> str:
    return '"' + v + '"'


def conf_text(s) -> str:
    def flag(v):
        return _q("true" if svc.flag(v) else "false")
    lines = ["// Written by ThothNAS (Updates › Automatic). Changes made here are overwritten.",
             'APT::Periodic::Update-Package-Lists "1";',
             f'APT::Periodic::Download-Upgradeable-Packages {_q("1" if s["mode"] == "download" else "0")};',
             f'APT::Periodic::Unattended-Upgrade {_q("1" if s["mode"] == "install" else "0")};']
    if s["sources"] != "default":
        lines += ["#clear Unattended-Upgrade::Allowed-Origins;", "#clear Unattended-Upgrade::Origins-Pattern;",
                  "Unattended-Upgrade::Origins-Pattern {"] + \
                 [f"    {_q(p)};" for p in chosen_patterns(s)] + ["};"]
    names = s["blacklist"].split()
    lines += ["#clear Unattended-Upgrade::Package-Blacklist;", "Unattended-Upgrade::Package-Blacklist {"] + \
             [f"    {_q(_blacklist_regex(n))};" for n in names if BLOCK_RE.match(n)] + ["};"]
    lines += [f"Unattended-Upgrade::Remove-Unused-Kernel-Packages {flag(s['remove_unused'])};",
              f"Unattended-Upgrade::Remove-New-Unused-Dependencies {flag(s['remove_unused'])};",
              f"Unattended-Upgrade::Remove-Unused-Dependencies {flag(s['remove_unused'])};",
              f"Unattended-Upgrade::Automatic-Reboot {_q('false' if s['reboot'] == 'never' else 'true')};",
              f"Unattended-Upgrade::Automatic-Reboot-WithUsers {flag(s['reboot_users'])};",
              "Unattended-Upgrade::Automatic-Reboot-Time "
              f"{_q(s['reboot_time'] if s['reboot'] == 'time' else 'now')};"]
    return "\n".join(lines) + "\n"


def timer_text(s) -> str:
    day = f"{s['day']} " if s["frequency"] == "weekly" else ""
    return ("# Written by ThothNAS (Updates › Automatic)\n[Timer]\nOnCalendar=\n"
            f"OnCalendar={day}*-*-* {s['time']}:00\nRandomizedDelaySec=0\n")


def _write(path, text) -> bool:
    return svc.write_file(path, text, 0o644, makedirs=True)


def apply(task) -> int:
    s = _settings()
    if not s["mode"]:
        task.write("Automatic updates use the system's own settings; nothing to write.\n")
        return 0
    _write(CONF, conf_text(s))
    task.write(f"Wrote {CONF}\n")
    if s["mode"] == "install":
        _write(TIMER_DROPIN, timer_text(s))
        task.write(f"Wrote {TIMER_DROPIN}\n")
    elif os.path.exists(TIMER_DROPIN):
        os.unlink(TIMER_DROPIN)
    rc = run_command(task, ["systemctl", "daemon-reload"], env=ENV)
    if s["mode"] != "off":
        # DietPi masks them and their services (a timer can't start one that's
        # masked), running its own update check instead
        rc = rc or run_command(task, ["systemctl", "unmask", "apt-daily.timer", TIMER, "apt-daily.service",
                                      "apt-daily-upgrade.service"], env=ENV)
        rc = rc or run_command(task, ["systemctl", "enable", "apt-daily.timer", TIMER], env=ENV)
        rc = rc or run_command(task, ["systemctl", "restart", "apt-daily.timer", TIMER], env=ENV)
    return rc


def _values(d, s) -> tuple:
    """(settings, error) from what the page sent."""
    v = dict(s)
    for k in ("mode", "frequency", "day", "time", "sources", "reboot", "reboot_time"):
        if k in d:
            v[k] = str(d[k]).strip()
    if v["mode"] not in MODES:
        return None, _("choose what to do with updates")
    if v["frequency"] not in ("daily", "weekly") or v["day"] not in DAYS or not TIME_RE.match(v["time"]):
        return None, _("choose when updates run, with the time as HH:MM")
    if v["sources"] not in SOURCES:
        return None, _("choose which updates to install")
    if "patterns" in d:
        pats = d["patterns"]
        if not isinstance(pats, list) or not all(isinstance(p, str) and PATTERN_RE.fullmatch(p) for p in pats):
            return None, _("one of the chosen package sources can't be used")
        v["patterns"] = json.dumps(sorted(set(pats)))
    if v["sources"] == "chosen" and not chosen_patterns(v):
        return None, _("choose at least one package source to take updates from")
    if "blacklist" in d:
        names = str(d["blacklist"]).replace(",", " ").split()
        bad = [n for n in names if not BLOCK_RE.match(n)]
        if bad:
            return None, _("not a package name: %(name)s (use lowercase names, with * at the end for every package starting with it)", name=bad[0])
        v["blacklist"] = " ".join(dict.fromkeys(names))
    if v["reboot"] not in REBOOTS or not TIME_RE.match(v["reboot_time"]):
        return None, _("choose when to restart, with the time as HH:MM")
    for k in ("remove_unused", "reboot_users"):
        if k in d:
            v[k] = "1" if svc.flag(d[k]) else "0"
    return v, ""


# --- What happened ---

LINE_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ (\w+) (.*)$")


def _log_lines():
    """The log's lines, oldest first, over its rotated copies too."""
    files = sorted(glob.glob(LOG + ".*"), key=lambda p: int(re.sub(r"\D", "", p[len(LOG) + 1:]) or 0),
                   reverse=True)
    for path in files + [LOG]:
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", errors="replace") as f:
                yield from f
        except OSError:
            continue


def runs(limit=50) -> list:
    """Each run of unattended-upgrade the log tells of, newest first."""
    out, run, entry = [], None, None

    def finish(e):
        if not run or not e:
            return
        level, msg = e
        first, _, rest = msg.partition("\n")
        low = msg.lower()
        if "dry-run" in low or "dry run" in low:
            run["dry"] = True
        m = re.match(r"Packages that will be upgraded: (.*)", first)
        if m:
            run["upgraded"] = m.group(1).split()
        m = re.match(r"Packages that were successfully auto-removed: (.*)", first)
        if m:
            run["removed"] = m.group(1).split()
        if first.startswith("Packages with upgradable origin but kept back"):
            run["kept"] = (first.partition(":")[2] + " " + rest).split()
        if first.startswith("All upgrades installed"):
            run["result"] = "installed"
        elif first.startswith("No packages found that can be upgraded"):
            run["result"] = "nothing"
        elif "upgrades failed" in first or level in ("ERROR", "CRITICAL"):
            run["result"] = "failed"
        if level in ("ERROR", "CRITICAL"):
            run["errors"].append(msg.strip())
        elif level == "WARNING":
            run["warnings"].append(msg.strip())

    for line in _log_lines():
        line = line.rstrip("\n")
        m = LINE_RE.match(line)
        if not m:
            if entry:
                entry = (entry[0], entry[1] + "\n" + line)
            continue
        finish(entry)
        entry = (m.group(2), m.group(3))
        if m.group(3).startswith("Starting unattended upgrades script"):
            run = {"start": m.group(1), "dry": False, "result": "", "upgraded": [], "removed": [],
                   "kept": [], "errors": [], "warnings": []}
            out.append(run)
            out[:] = out[-limit:]
    finish(entry)
    return out[::-1]


def reboot_needed() -> dict:
    return svc.restart_needed()


def restarts_itself() -> bool:
    """Whether unattended-upgrades restarts the system after installing."""
    s = current()
    return s["mode"] == "install" and s["reboot"] != "never"


def check():
    """Notify about runs since the last check (not the dry runs started from
    the page). The first time, only remembers where the log is."""
    if not os.path.exists(LOG):
        return
    done = [r for r in runs() if r["result"] or r["errors"]]
    last = get_setting(PREFIX + "notified")
    if done:
        set_setting(PREFIX + "notified", done[0]["start"])
    if last is None:
        return
    for r in reversed([r for r in done if r["start"] > last and not r["dry"]]):
        if not (r["upgraded"] or r["removed"] or r["errors"]):
            continue
        body = []
        if r["upgraded"]:
            body.append("Updated:\n" + "\n".join(f"  {p}" for p in r["upgraded"]))
        if r["removed"]:
            body.append("Removed as nothing needs them any more:\n" + "\n".join(f"  {p}" for p in r["removed"]))
        if r["kept"]:
            body.append("Left for you to update on the Updates page:\n" + "\n".join(f"  {p}" for p in r["kept"]))
        if r["errors"]:
            body.append("What went wrong:\n" + "\n".join(r["errors"]))
        # A restart still needed is the "restart" event's, sent by notifications.py
        n = len(r["upgraded"])
        subject = ("Automatic updates failed" if r["result"] == "failed" or r["errors"] else
                   f"Installed {n} update{'s' if n != 1 else ''} automatically" if n else
                   "Removed packages nothing needs any more")
        notify.send("autoupdate", subject, "\n\n".join(body),
                    level="error" if r["errors"] else "info")


notify.register_check("autoupdate", check, 600)


# --- Routes ---

@autoupdate_bp.route("/api/status")
@login_required
def status():
    """Everything but the package sources, which need apt-cache: while apt is at
    work (as it is just after the feature is installed) that can take minutes,
    so the page fetches them on their own (/api/sources)."""
    from modules.updates import apt_busy
    conf = apt_config()
    s = _settings()
    # The file goes when the feature is uninstalled: then the system's settings apply again
    managed = bool(s["mode"]) and os.path.exists(CONF)
    form = s if managed else current(conf)
    _rc, nxt = _run("systemctl", "show", TIMER, "-p", "NextElapseUSecRealtime", "--value")
    _rc, enabled = _run("systemctl", "is-enabled", TIMER)
    history = runs(1)
    return jsonify({"managed": managed, "settings": {**form, "patterns": json.loads(form["patterns"] or "[]")},
                    "now": current(conf), "codename": _distro()[1], "apt_busy": apt_busy(),
                    "timer": {"next": nxt.strip(), "enabled": enabled.strip() in ("enabled", "static")},
                    "last": history[0] if history else None, "reboot": reboot_needed()})


@autoupdate_bp.route("/api/sources")
@login_required
def sources_api():
    """The package sources, and which the settings use, the system would use by
    itself and give security fixes."""
    srcs = sources()
    if srcs is None:
        return jsonify({"error": _("apt couldn't list the package sources. If it's busy installing or "
                                   "checking for updates, try again in a few minutes.")}), 503
    conf = apt_config()
    s = _settings()
    managed = bool(s["mode"]) and os.path.exists(CONF)
    distro = _distro()
    used = chosen_patterns(s) if managed and s["sources"] != "default" else effective_patterns(conf)
    default = effective_patterns(apt_config(without_ours=True)) if os.path.exists(CONF) else effective_patterns(conf)
    for src in srcs:
        src["used"] = any(matches(p, src, distro) for p in used)
        src["default"] = any(matches(p, src, distro) for p in default)
        src["security"] = any(matches(p, src, distro) for p in security_patterns())
    return jsonify({"sources": srcs, "patterns": used})


@autoupdate_bp.route("/api/settings", methods=["PUT"])
@login_required
def save():
    s = _settings()
    v, err = _values(request.get_json(silent=True) or {}, s if s["mode"] and os.path.exists(CONF) else current())
    if err:
        return jsonify({"error": err}), 400
    svc.save_settings(PREFIX, v)
    return task_response(start_task("Save the automatic update settings", apply))


@autoupdate_bp.route("/api/history")
@login_required
def history():
    return jsonify(runs())


@autoupdate_bp.route("/api/run", methods=["POST"])
@login_required
def run_now():
    dry = svc.flag((request.get_json(silent=True) or {}).get("dry"))
    cmd = ["unattended-upgrade", "-v"] + (["--dry-run"] if dry else [])
    return task_response(start_task("Preview automatic updates" if dry else "Run automatic updates now",
                                    lambda task: wait_for_run(task) or run_command(task, cmd, env=ENV)))


def wait_for_run(task) -> int:
    """Wait for a run already going (the timer's, or one started from a shell)
    to end, rather than fail on its lock. 0 when it's this one's turn."""
    from modules.updates import locked
    start, said = time.monotonic(), False
    while locked([RUN_LOCK]):
        if getattr(task, "cancelled", False):
            return 130
        if time.monotonic() - start > WAIT:
            task.write("They are still running after an hour; try again later.\n")
            return 1
        if not said:
            task.write("Automatic updates are already running; waiting for them to finish...\n")
            said = True
        time.sleep(5)
    return 0


def restore_apply(write) -> int:
    return apply(WriteTask(write))


register_apply("autoupdate", restore_apply, "services", feature=FEATURE.id)
