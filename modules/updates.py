#!/usr/bin/env python3
"""System updates module: apt-get wrapper. Checking streams its output; what
installs or removes packages runs as a background task, so it keeps going
and can be followed again when the page is left (a dropped stream would stop
reading apt's output part way through an upgrade)."""

import gzip
import os
import subprocess
import logging
import re
import json
import threading
import time
from flask import Blueprint, render_template, request, jsonify, Response, stream_with_context
from auth import login_required
from db import get_setting, set_setting
from features import BIN_DIR
from i18n import gettext as _
from modules import dietpi
from modules.aptrepos import repair_own_key
from restore import register_apply
from tasks import find_task, run_command, start_task, task_response

logger = logging.getLogger(__name__)
updates_bp = Blueprint("updates", __name__)

APT_ENV = {
    "DEBIAN_FRONTEND": "noninteractive",
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
}
APT_CONFFLAGS = [
    "-o", "Dpkg::Options::=--force-confdef",
    "-o", "Dpkg::Options::=--force-confold",
]


PKG_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9.+\-]{0,127}$')
# apt holds lock-frontend for a whole run, dpkg holds lock while it works
DPKG_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock")

_apt_lock = threading.Lock()
_apt_task = None


def running_task():
    """The apt task started from this page that is still running, or None."""
    t = find_task(_apt_task) if _apt_task else None
    return t if t and not t.done else None


def _start_apt(cmd):
    """Run an apt-get command as a task, one at a time: a second one would only
    fail on apt's lock."""
    global _apt_task
    with _apt_lock:
        if running_task():
            return jsonify({"error": _("Another package change is still running")}), 409
        if power_update_running():
            return jsonify({"error": _("Updates are being installed before a restart or shutdown")}), 409
        if dietpi.running():
            return jsonify({"error": _("DietPi is being updated")}), 409
        title = " ".join(a for a in cmd if not a.startswith("-") and "::" not in a)
        _apt_task = start_task(title, lambda t: run_command(t, cmd, env=APT_ENV))
    return task_response(_apt_task)


def apt_busy() -> bool:
    """Whether apt or dpkg is running, from here, automatic updates or a shell:
    someone holds dpkg's lock."""
    return locked(DPKG_LOCKS)


def locked(paths) -> bool:
    """Whether a process holds a lock on one of these files. Read from
    /proc/locks so asking doesn't take it."""
    want = set()
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        want.add((os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
    if not want:
        return False
    try:
        with open("/proc/locks") as f:
            for line in f:
                # 1: POSIX  ADVISORY  WRITE 1234 08:01:131090 0 EOF  (device in hex)
                parts = line.split()
                dev = next((p for p in parts if p.count(":") == 2), None)
                if dev:
                    major, minor, ino = dev.split(":")
                    if (int(major, 16), int(minor, 16), int(ino)) in want:
                        return True
    except (OSError, ValueError):
        pass
    return False


def _sse_response(generator):
    return Response(
        stream_with_context(generator),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",   # disable nginx buffering
        },
    )


def _parse_upgradable(raw: str) -> list:
    packages = []
    for line in raw.splitlines():
        m = re.match(
            r'^([^/]+)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: ([^\]]+)\]', line
        )
        if m:
            packages.append({
                "name": m.group(1),
                "repo": m.group(2),
                "new_version": m.group(3),
                "arch": m.group(4),
                "old_version": m.group(5),
            })
    return packages


def _mark_kept(packages: list) -> list:
    """Mark the updates Upgrade All would skip ("kept back"): "phasing" when the
    release is still rolling out to other machines, "dist" when it needs packages
    removed (Dist-Upgrade installs those). Held ones the page shows itself.
    Simulated with Upgrade All's own options, so the two agree."""
    if not packages:
        return packages
    try:
        r = subprocess.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                           capture_output=True, text=True, timeout=60, env=APT_ENV)
    except (OSError, subprocess.TimeoutExpired):
        return packages
    if r.returncode != 0:
        return packages
    upgrading, phased, section = set(), set(), None
    for line in r.stdout.splitlines():
        if line.startswith("Inst "):
            upgrading.add(line.split()[1].split(":")[0])
        elif line.startswith(" ") and section == "phasing":
            phased.update(n.split(":")[0] for n in line.split())
        elif not line.startswith(" "):
            section = "phasing" if "phasing" in line else None
    for p in packages:
        if p["name"] not in upgrading:
            p["kept"] = "phasing" if p["name"] in phased else "dist"
    return packages


def pending(kept: bool = False) -> list:
    """The updates waiting, from the package lists as they are (no apt-get update).
    kept marks the ones a plain upgrade skips, which takes a simulated upgrade."""
    r = subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=60, env=APT_ENV)
    packages = _parse_upgradable(r.stdout)
    return _mark_kept(packages) if kept else packages


# Touched after every successful apt-get update by packaging/apt-update-stamp.conf
# (and by api_check, for a checkout without the hook). apt sets the lists' own
# times to the server's, so they can't tell when apt last looked.
UPDATE_STAMP = "/var/lib/thothnas/apt-update-stamp"
APT_LISTS = "/var/lib/apt/lists"


def lists_updated():
    """When the package lists were last updated (epoch seconds), or None.
    Without the stamp, the lists folder's time is when one last changed:
    no later than the last update, so never fresher than it really is."""
    for path in (UPDATE_STAMP, APT_LISTS):
        try:
            return os.stat(path).st_mtime
        except OSError:
            pass
    return None


def _touch_stamp():
    try:
        os.makedirs(os.path.dirname(UPDATE_STAMP), exist_ok=True)
        with open(UPDATE_STAMP, "a"):
            pass
        os.utime(UPDATE_STAMP)
    except OSError as e:
        logger.warning("Could not write %s: %s", UPDATE_STAMP, e)


# --- Update, then restart or shut down (the Power window) ---

POWER_UNIT = "thothnas-update-power"
POWER_LOG = "/run/thothnas-update-power.log"


def power_update_running() -> bool:
    r = subprocess.run(["systemctl", "is-active", POWER_UNIT], capture_output=True, text=True)
    return r.stdout.strip() in ("active", "activating")


def update_then_power(task, action) -> int:
    """Start bin/tn-update-power as a unit of its own (so a restart of
    ThothNAS during the update doesn't stop it) and follow its log. Stop
    lets the updates finish but keeps the system on."""
    for path in (POWER_LOG, POWER_LOG + ".cancel"):
        if os.path.exists(path):
            os.unlink(path)
    open(POWER_LOG, "w").close()
    r = subprocess.run(["systemd-run", f"--unit={POWER_UNIT}", "--collect", "-p", "Type=exec",
                        "--description=Install updates, then restart or shut down",
                        os.path.join(BIN_DIR, "tn-update-power"), action, POWER_LOG],
                       capture_output=True, text=True)
    if r.returncode:
        task.write(r.stderr or r.stdout)
        return r.returncode

    def cancel():
        open(POWER_LOG + ".cancel", "w").close()
        task.write("\nThe updates still finish installing, but the system will stay on.\n")
    return _follow_unit(task, POWER_LOG, power_update_running, cancel)


def _follow_unit(task, log, running, cancel, clean=None) -> int:
    """Show a unit's log in a task until its last line, "TN-RC <exit code>".
    cancel is called once when the task is stopped, which the unit survives."""
    pos, told, rest = 0, False, ""
    while True:
        alive = running()    # before reading: what it wrote last is then read too
        if task.cancelled and not told:
            cancel()
            told = True
        with open(log, errors="replace") as f:
            f.seek(pos)
            new = f.read()
            pos = f.tell()
        # Whole lines only, so neither the last line nor a colour code is cut in two
        lines, nl, rest = (rest + new).rpartition("\n")
        if nl:
            task.write(clean(lines + nl) if clean else lines + nl)
            m = re.search(r"^TN-RC (\d+)$", lines, re.M)
            if m:
                return int(m.group(1))
        if not new and not alive:
            task.write(f"{rest}\nThe update stopped without saying how it went.\n")
            return 1
        time.sleep(1)


# --- DietPi's own update ---

DIETPI_TITLE = "DietPi update"


def _follow_dietpi(task) -> int:
    def cancel():
        task.write("\nDietPi's update can't be stopped partway: it goes on.\n")
    return _follow_unit(task, dietpi.LOG, dietpi.running, cancel, dietpi.clean)


def _update_dietpi(task) -> int:
    """Start bin/tn-dietpi-update as a unit of its own and follow its log."""
    open(dietpi.LOG, "w").close()
    r = subprocess.run(["systemd-run", f"--unit={dietpi.UNIT}", "--collect", "-p", "Type=exec",
                        "--description=Update DietPi",
                        os.path.join(BIN_DIR, "tn-dietpi-update"), dietpi.LOG],
                       capture_output=True, text=True)
    if r.returncode:
        task.write(r.stderr or r.stdout)
        return r.returncode
    return _follow_dietpi(task)


@updates_bp.route("/api/dietpi")
@login_required
def api_dietpi():
    return jsonify(dietpi.state())


@updates_bp.route("/api/dietpi", methods=["POST"])
@login_required
def api_dietpi_update():
    global _apt_task
    error = dietpi.refused()
    if error:
        return jsonify({"error": error}), 400
    with _apt_lock:
        if dietpi.running():
            return jsonify({"error": _("DietPi is being updated")}), 409
        # It upgrades packages too, and would fail on apt's lock partway
        if running_task() or power_update_running() or apt_busy():
            return jsonify({"error": _("Another package change is still running")}), 409
        _apt_task = start_task(DIETPI_TITLE, _update_dietpi)
    return task_response(_apt_task)


@updates_bp.route("/api/pending")
@login_required
def api_pending():
    try:
        return jsonify({"count": len(pending()), "running": power_update_running()})
    except (OSError, subprocess.TimeoutExpired) as e:
        return jsonify({"error": str(e)}), 500


@updates_bp.route("/api/list")
@login_required
def api_list():
    """The updates waiting from the lists as they are, and how old those are,
    so the page can show them without checking again when they're recent."""
    try:
        return jsonify({"packages": pending(kept=True), "updated": lists_updated()})
    except (OSError, subprocess.TimeoutExpired) as e:
        return jsonify({"error": str(e)}), 500


@updates_bp.route("/")
@login_required
def index():
    return render_template("updates/index.html", dietpi=dietpi.state())


@updates_bp.route("/api/check", methods=["POST"])
@login_required
def api_check():
    """Stream apt-get update output, then emit package list as a JSON event."""
    def generate():
        repaired = repair_own_key()
        if repaired:
            yield f"data: {repaired.strip()}\n\n"
        # Stream apt-get update
        yield "data: Running apt-get update…\n\n"
        proc = subprocess.Popen(
            ["apt-get", "update", "-q"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=APT_ENV,
        )
        for line in proc.stdout:
            yield f"data: {line.rstrip()}\n\n"
        proc.wait()

        if proc.returncode != 0:
            yield "event: done\ndata: 1\n\n"
            return
        _touch_stamp()

        # Get upgradable list (quiet — just parse it)
        yield "data: \ndata: Fetching upgradable package list…\n\n"
        r2 = subprocess.run(
            ["apt", "list", "--upgradable"],
            capture_output=True, text=True, timeout=30, env=APT_ENV,
        )
        packages = _mark_kept(_parse_upgradable(r2.stdout))
        yield f"data: Found {len(packages)} upgradable package(s).\n\n"

        # Emit structured data as a named event
        yield f"event: packages\ndata: {json.dumps(packages)}\n\n"
        yield f"event: updated\ndata: {lists_updated() or 0}\n\n"

        if dietpi.state():
            yield "data: \ndata: Looking for a new DietPi version…\n\n"
            checked = False
            for line in dietpi.check():
                if isinstance(line, bool):
                    checked = line
                else:
                    yield f"data: {line}\n\n"
            yield f"event: dietpi\ndata: {json.dumps({**dietpi.state(), 'checked': checked})}\n\n"
        yield "event: done\ndata: 0\n\n"

    return _sse_response(generate())


@updates_bp.route("/api/upgrade", methods=["POST"])
@login_required
def api_upgrade():
    # --with-new-pkgs: an update that needs a package not installed yet (a
    # new dependency, a new kernel) comes too, instead of being kept back.
    # Never removes anything; that is what Dist-Upgrade is for.
    return _start_apt(["apt-get", "upgrade", "--with-new-pkgs", "-y"] + APT_CONFFLAGS)


@updates_bp.route("/api/dist-upgrade", methods=["POST"])
@login_required
def api_dist_upgrade():
    return _start_apt(["apt-get", "dist-upgrade", "-y"] + APT_CONFFLAGS)


@updates_bp.route("/api/autoremove", methods=["POST"])
@login_required
def api_autoremove():
    return _start_apt(["apt-get", "autoremove", "-y"])


@updates_bp.route("/api/running")
@login_required
def api_running():
    """The package change still running, so a reopened page can follow it again."""
    global _apt_task
    with _apt_lock:
        # DietPi's update goes on when it restarts ThothNAS, which loses the task
        if not running_task() and dietpi.running():
            _apt_task = start_task(DIETPI_TITLE, _follow_dietpi)
        t = running_task()
    return jsonify({"task": t.id, "title": t.title, "dietpi": t.title == DIETPI_TITLE} if t else {})


# --- Package search / install / remove ---

@updates_bp.route("/api/search")
@login_required
def api_search():
    q = request.args.get("q", "").strip()
    # apt-cache would read text starting with - as one of its options
    if not q or len(q) < 2 or q.startswith("-"):
        return jsonify([])
    try:
        r = subprocess.run(
            ["apt-cache", "search", "--names-only", q],
            capture_output=True, text=True, timeout=15, env=APT_ENV,
        )
        results = []
        for line in r.stdout.splitlines():
            parts = line.split(" - ", 1)
            if parts:
                results.append({
                    "name": parts[0].strip(),
                    "description": parts[1].strip() if len(parts) > 1 else "",
                })
        return jsonify(sorted(results, key=lambda x: x["name"])[:200])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@updates_bp.route("/api/info/<package>")
@login_required
def api_info(package):
    if not PKG_RE.fullmatch(package):
        return jsonify({"error": _("Invalid package name")}), 400
    try:
        r = subprocess.run(
            ["apt-cache", "show", package],
            capture_output=True, text=True, timeout=10, env=APT_ENV,
        )
        fields = {}
        for line in r.stdout.splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                fields.setdefault(k.strip(), v.strip())
        return jsonify(fields)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


VERSION_RE = re.compile(r'^[A-Za-z0-9.+~:-]{1,128}$')
# The header of a changelog entry: "thothnas (1.0.1) stable; urgency=medium"
ENTRY_RE = re.compile(r'^\S+ \(([^)\s]+)\)')


def changes_since(text: str, installed: str) -> str:
    """The entries of a changelog newer than the version installed: the whole
    history of a Debian package would bury what this update brings."""
    import apt_pkg
    apt_pkg.init_system()
    keep = []
    for line in text.splitlines():
        m = ENTRY_RE.match(line)
        if m and installed and apt_pkg.version_compare(m.group(1), installed) <= 0:
            break
        keep.append(line)
    return "\n".join(keep).strip()


@updates_bp.route("/api/changelog/<package>")
@login_required
def api_changelog(package):
    """What's new in an update: the release notes apt fetches for it (from
    Debian's or Ubuntu's servers, or ThothNAS's repository, see
    packaging/apt-changelogs.conf), only the entries since the installed version."""
    version = request.args.get("version", "")
    if not PKG_RE.fullmatch(package) or not VERSION_RE.fullmatch(version):
        return jsonify({"error": _("Invalid package or version")}), 400
    installed = subprocess.run(["dpkg-query", "-W", "-f", "${Version}", package],
                               capture_output=True, text=True, env=APT_ENV).stdout.strip()
    try:
        r = subprocess.run(["apt-get", "-qq", "changelog", f"{package}={version}"],
                           capture_output=True, text=True, timeout=60, env=APT_ENV)
    except subprocess.TimeoutExpired:
        return jsonify({"error": _("Fetching the release notes took too long")}), 504
    if r.returncode or not r.stdout.strip():
        logger.info("No changelog for %s %s: %s", package, version, r.stderr.strip())
        return jsonify({"error": _("No release notes found for %(package)s %(version)s. The repository may not publish them, or the internet can't be reached.", package=package, version=version)}), 404
    return jsonify({"installed": installed, "notes": changes_since(r.stdout, installed) or r.stdout.strip()})


@updates_bp.route("/api/install", methods=["POST"])
@login_required
def api_install():
    package = (request.json or {}).get("package", "").strip()
    if not PKG_RE.match(package):
        return jsonify({"error": _("Invalid package name")}), 400
    return _start_apt(["apt-get", "install", "-y", package] + APT_CONFFLAGS)


# One update by itself: only a package already installed (--only-upgrade), and
# never a removal (--no-remove: apt stops instead; Dist-Upgrade does those)
UPGRADE_ONE = ["apt-get", "install", "-y", "--only-upgrade", "--no-remove"]
INST_RE = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+)")


def _upgrade_plan(package) -> dict:
    """What updating one package changes, from apt's dry run: the package,
    the others updated with it, and new ones it needs."""
    r = subprocess.run(UPGRADE_ONE[:2] + ["-s"] + UPGRADE_ONE[3:] + [package], capture_output=True, text=True,
                       timeout=120, env=APT_ENV)
    if r.returncode:
        lines = [l[3:] for l in r.stdout.splitlines() + r.stderr.splitlines() if l.startswith("E: ")]
        raise ValueError(" ".join(lines) or (r.stderr or r.stdout).strip() or "apt can't install this update")
    plan = {"upgrade": [], "install": []}
    for line in r.stdout.splitlines():
        m = INST_RE.match(line)
        if m:
            name = m.group(1).split(":")[0]
            plan["upgrade" if m.group(2) else "install"].append(
                {"name": name, "old_version": m.group(2) or "", "new_version": m.group(3)})
    if not any(p["name"] == package for p in plan["upgrade"]):
        raise ValueError(_("%(package)s has no update to install", package=package))
    return plan


@updates_bp.route("/api/upgrade-one/plan")
@login_required
def api_upgrade_one_plan():
    package = request.args.get("package", "").strip()
    if not PKG_RE.fullmatch(package):
        return jsonify({"error": _("Invalid package name")}), 400
    try:
        return jsonify(_upgrade_plan(package))
    except ValueError as e:
        return jsonify({"error": str(e)}), 409
    except subprocess.TimeoutExpired:
        return jsonify({"error": _("apt took too long to answer")}), 504


@updates_bp.route("/api/upgrade-one", methods=["POST"])
@login_required
def api_upgrade_one():
    package = str((request.get_json(silent=True) or {}).get("package", "")).strip()
    if not PKG_RE.fullmatch(package):
        return jsonify({"error": _("Invalid package name")}), 400
    return _start_apt(UPGRADE_ONE + APT_CONFFLAGS + [package])


@updates_bp.route("/api/remove", methods=["POST"])
@login_required
def api_remove():
    d = request.json or {}
    package = d.get("package", "").strip()
    purge   = d.get("purge", False)
    if not PKG_RE.match(package):
        return jsonify({"error": _("Invalid package name")}), 400
    return _start_apt(["apt-get", "purge" if purge else "remove", "-y", package])


@updates_bp.route("/api/installed")
@login_required
def api_installed():
    """Return installed packages with name, version, description."""
    q = request.args.get("q", "").strip()
    try:
        r = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${binary:Summary}\t${db:Status-Abbrev}\n"],
            capture_output=True, text=True, timeout=30, env=APT_ENV,
        )
        results = []
        for line in r.stdout.splitlines():
            parts = line.split("\t", 3)
            if len(parts) < 4:
                continue
            name, version, summary, status = parts
            if not status.startswith("ii"):
                continue
            if q and q.lower() not in name.lower() and q.lower() not in summary.lower():
                continue
            results.append({"name": name, "version": version, "description": summary})
        return jsonify(results)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# --- Held packages (apt-mark hold): kept at the version installed ---

HOLDS_KEY = "updates_holds"
HOLD_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}(:[a-z0-9-]+)?$")


def held() -> list:
    r = subprocess.run(["apt-mark", "showhold"], capture_output=True, text=True, timeout=60, env=APT_ENV)
    return sorted(n for n in r.stdout.split() if HOLD_RE.match(n))


def _versions(names) -> dict:
    if not names:
        return {}
    r = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", *names],
                       capture_output=True, text=True, timeout=60, env=APT_ENV)
    out = {}
    for line in r.stdout.splitlines():
        p = line.split("\t")
        # The first letter is what's wanted (i install, h hold), the second what is
        if len(p) == 3 and p[2][1:2] == "i":
            out[p[0]] = p[1]
    return out


def _sync_holds(names):
    """The database keeps the list, so a configuration restore holds them again."""
    set_setting(HOLDS_KEY, json.dumps(names))


@updates_bp.route("/api/holds")
@login_required
def api_holds():
    try:
        names = held()
    except (OSError, subprocess.TimeoutExpired) as e:
        return jsonify({"error": str(e)}), 500
    _sync_holds(names)
    versions = _versions(names)
    return jsonify([{"name": n, "version": versions.get(n.split(":")[0], "")} for n in names])


@updates_bp.route("/api/holds", methods=["POST"])
@login_required
def api_hold():
    d = request.get_json(silent=True) or {}
    package = str(d.get("package") or "").strip().lower()
    if not HOLD_RE.match(package):
        return jsonify({"error": _("enter a package name, such as zfsutils-linux")}), 400
    hold = bool(d.get("hold", True))
    if hold and not _versions([package.split(":")[0]]):
        return jsonify({"error": _("%(package)s isn't installed", package=package)}), 400
    r = subprocess.run(["apt-mark", "hold" if hold else "unhold", package],
                       capture_output=True, text=True, timeout=120, env=APT_ENV)
    if r.returncode:
        return jsonify({"error": (r.stderr or r.stdout).strip() or "apt-mark failed"}), 500
    _sync_holds(held())
    return jsonify({"ok": True})


# --- History: what apt installed and removed, from its own logs ---

APT_LOG_DIR = "/var/log/apt"
HIST_START_RE = re.compile(r"^\d{4}-\d\d-\d\d  \d\d:\d\d:\d\d$")
HIST_PKG_RE = re.compile(r"(\S+?) \(([^)]*)\)(?:, |$)")
HIST_ACTIONS = {"Install": "install", "Upgrade": "upgrade", "Downgrade": "downgrade",
                "Reinstall": "reinstall", "Remove": "remove", "Purge": "purge"}
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Z0-9]|[\x00-\x08\x0b-\x1f\x7f]")
TERM_MAX = 4 * 1024 * 1024


def _apt_logs(base):
    """<base>, <base>.1(.gz), <base>.2.gz... newest first, as logrotate leaves them."""
    def num(name):
        m = re.fullmatch(re.escape(base) + r"\.(\d+)(\.gz)?", name)
        return int(m.group(1)) if m else None
    try:
        names = os.listdir(APT_LOG_DIR)
    except OSError:
        return []
    rotated = sorted((n for n in names if num(n) is not None), key=num)
    return [os.path.join(APT_LOG_DIR, n) for n in ([base] if base in names else []) + rotated]


def _open_log(path):
    # Split on \n only: progress bars redraw with \r inside a line, which _term_line undoes
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace", newline="\n")
    return open(path, encoding="utf-8", errors="replace", newline="\n")


def _hist_packages(action, text) -> list:
    out = []
    for name, inner in HIST_PKG_RE.findall(text):
        vers = [v.strip() for v in inner.split(",")]
        pkg, _, arch = name.partition(":")
        p = {"action": action, "name": pkg, "arch": arch, "old": "", "new": "", "auto": "automatic" in vers}
        vers = [v for v in vers if v != "automatic"]
        if action in ("upgrade", "downgrade"):
            p["old"], p["new"] = (vers + ["", ""])[:2]
        elif action in ("remove", "purge"):
            p["old"] = vers[0] if vers else ""
        else:
            p["new"] = vers[0] if vers else ""
        out.append(p)
    return out


def _hist_file(path) -> list:
    entries, e = [], None
    try:
        with _open_log(path) as f:
            for line in f:
                key, sep, value = line.rstrip("\n").partition(": ")
                if not sep:
                    continue
                if key == "Start-Date":
                    e = {"start": value.strip(), "end": "", "command": "", "by": "", "error": "", "packages": []}
                    entries.append(e)
                elif e is None:
                    continue
                elif key == "End-Date":
                    e["end"] = value.strip()
                elif key == "Commandline":
                    e["command"] = value.strip()
                elif key == "Requested-By":
                    e["by"] = value.split(" (")[0].strip()
                elif key == "Error":
                    e["error"] = value.strip()
                elif key in HIST_ACTIONS:
                    e["packages"] += _hist_packages(HIST_ACTIONS[key], value)
    except (OSError, EOFError, gzip.BadGzipFile) as err:
        logger.warning("reading %s: %s", path, err)
    return entries


def apt_history(limit=1000) -> list:
    """apt's runs, newest first, from history.log and the rotated copies.
    apt writes End-Date only when it finishes, so the newest run without one
    is still running while apt is; any other was cut short."""
    out = []
    for path in _apt_logs("history.log"):
        out += _hist_file(path)[::-1]
        if len(out) >= limit:
            break
    out = out[:limit]
    for e in out:
        e["running"] = False
    if out and not out[0]["end"] and not out[0]["error"]:
        out[0]["running"] = apt_busy()
    return out


def _term_line(line):
    # Progress bars redraw a line with \r: what was left on screen is the last part
    parts = [p for p in line.rstrip("\n").split("\r") if p.strip()]
    return ANSI_RE.sub("", parts[-1] if parts else "")


def apt_term_log(start):
    """The screen output of the run that started at <start>, or None."""
    marker = f"Log started: {start}"
    for path in _apt_logs("term.log"):
        lines, size, found = [], 0, False
        try:
            with _open_log(path) as f:
                for line in f:
                    if not found:
                        found = line.startswith(marker)
                        if not found:
                            continue
                    elif line.startswith("Log started: "):
                        break
                    if size < TERM_MAX:
                        lines.append(_term_line(line))
                        size += len(line)
                    if line.startswith("Log ended: "):
                        break
        except (OSError, EOFError, gzip.BadGzipFile) as err:
            logger.warning("reading %s: %s", path, err)
            continue
        if found:
            if size >= TERM_MAX:
                lines.append("… (cut short: the log is too long to show here)")
            return "\n".join(lines)
    return None


@updates_bp.route("/api/history")
@login_required
def api_history():
    return jsonify(apt_history())


@updates_bp.route("/api/history/log")
@login_required
def api_history_log():
    start = request.args.get("start", "")
    if not HIST_START_RE.match(start):
        return jsonify({"error": _("bad start time")}), 400
    text = apt_term_log(start)
    if text is None:
        return jsonify({"error": _("apt's screen log for this run is gone (old logs are deleted after a year)")}), 404
    return jsonify({"log": text})


def restore_apply(write) -> int:
    """Hold again the packages that were held, those installed."""
    try:
        names = [n for n in json.loads(get_setting(HOLDS_KEY) or "[]") if HOLD_RE.match(str(n))]
    except ValueError:
        names = []
    installed = _versions([n.split(":")[0] for n in names])
    names = [n for n in names if n.split(":")[0] in installed]
    if not names:
        return 0
    r = subprocess.run(["apt-mark", "hold", *names], capture_output=True, text=True, timeout=120, env=APT_ENV)
    write(r.stdout + r.stderr)
    return r.returncode


register_apply("updates", restore_apply, "services")
