#!/usr/bin/env python3
"""Optional features and the packages they need.

A section of ThothNAS that needs extra packages registers a Feature. Its
packages are installed on demand from the Features page, never up front.

Each installed feature is a small generated metapackage,
thothnas-feature-<id>, that Depends on the feature's packages. apt pulls
those in marked as automatically installed, so it keeps the bookkeeping:
uninstalling removes the metapackage plus whatever apt would now autoremove
because of it, and a package another feature (or the user) still needs is
left alone. Packages are removed, never purged, so config and data stay.

The metapackage version is <n>+<hash of the package list>. When an update
of ThothNAS changes a feature's packages, the feature shows as outdated and
installing it again brings it up to date; n goes up each time so apt sees
an upgrade (a bare hash can sort lower and apt refuses the downgrade).
"""

import fcntl
import functools
import hashlib
import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Union

from flask import Blueprint, jsonify, render_template, request, session
from markupsafe import Markup, escape

from ansible_runner import get_ansible_dir, run_playbook
from auth import login_required
from i18n import N_, gettext as _
from prefs import get_prefs, set_prefs
from tasks import start_task, task_response

logger = logging.getLogger(__name__)
features_bp = Blueprint("features", __name__)

META_PREFIX = "thothnas-feature-"
BIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")
_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

_STATUS_TTL = 10
_status_cache = {"at": 0.0, "pkgs": {}}
# update_reason and unavailable run commands (ZFS's also searches
# /lib/modules: ~200 ms on an ARM board), and the sidebar asks on every
# page: kept a minute, or until the package list is refreshed (the Features
# page, installs)
_REASON_TTL = 60
_reason_cache = {}  # (feature id, "update" or "unavailable") -> (time, reason)


def _cached_reason(feature, kind, fn, refresh=False) -> str:
    at, reason = _reason_cache.get((feature.id, kind), (0.0, ""))
    if refresh or time.time() - at > _REASON_TTL:
        reason = fn()
        _reason_cache[(feature.id, kind)] = (time.time(), reason)
    return reason
_status_lock = threading.Lock()
# One install/uninstall at a time; apt would lock the others out anyway
_action_lock = threading.Lock()


@dataclass
class Feature:
    id: str
    name: str
    description: str
    packages: list
    section: str = N_("Other")
    icon: str = "fa fa-puzzle-piece"
    # systemd units enabled and started after install
    services: list = field(default_factory=list)
    # Long-running units the dashboard's System services card watches, when
    # they aren't all in services (or a function returning them, for units
    # named after what's configured); listeners' units are added on their own
    daemons: Union[list, Callable[[], list]] = field(default_factory=list)
    # Optional task files (relative to the ansible dir) included by the
    # generic playbooks, e.g. to add a third-party apt repository first.
    # pre_install may set the fact extra_packages to add host-specific
    # packages (say, kernel headers) to the metapackage for this install.
    pre_install: str = ""
    post_install: str = ""
    post_uninstall: str = ""
    # Extra variables for those task files: a dict, or a function returning
    # one when they depend on settings
    hook_vars: Union[dict, Callable[[], dict]] = field(default_factory=dict)
    needs_reboot: bool = False
    # False installs without the packages' Recommends (which can pull in
    # things like a mail server); list anything wanted in packages instead
    install_recommends: bool = True
    # Shown when confirming an install, for anything beyond adding packages
    install_note: str = ""
    # For features without a page of their own: where they're used, e.g.
    # "Filesystems › ZFS" (the Features page shows it instead of a sidebar toggle)
    lives_on: str = ""
    # Returns why the feature can't be uninstalled right now, or "" if it can
    in_use: Optional[Callable[[], str]] = None
    # Returns why the feature can't be installed on this system at all (its
    # packages don't exist for this distribution, say), or "" if it can
    unavailable: Optional[Callable[[], str]] = None
    # In a container (LXC, Docker...): what the feature needs that only the
    # host has, e.g. "the disks themselves"; it can't be installed there
    host_only: str = ""
    # In a container: a device the host has to pass in, e.g. "/dev/kvm"; the
    # feature can be installed once it's there
    needs_device: str = ""
    # Returns whether the section can be used, for features whose section
    # works without every package (docker.io instead of docker-ce, say);
    # by default every package must be installed
    ready: Optional[Callable[[], bool]] = None
    # Returns why an installed feature should be installed again even though
    # its package list hasn't changed (say, a better source for its packages
    # appeared), or "" when it shouldn't
    update_reason: Optional[Callable[[], str]] = None
    # Units the packages start that stay off until turned on in ThothNAS:
    # sets post_install to sharing/service_off.yml and its feature_service
    off_after_install: Union[str, list] = ""
    # Values for the %(name)s placeholders in the texts above (marked with
    # N_() where they're written and translated where they're shown)
    text_vars: dict = field(default_factory=dict)

    def text(self, attr: str) -> str:
        """One of the texts above, in the request's language."""
        s = getattr(self, attr)
        if not s:
            return ""
        s = _(s)
        return s % self.text_vars if self.text_vars else s

    def __post_init__(self):
        if self.off_after_install:
            if self.post_install or callable(self.hook_vars):
                raise ValueError(f"{self.id}: off_after_install takes the post_install hook")
            self.post_install = "sharing/service_off.yml"
            self.hook_vars = {**self.hook_vars, "feature_service": self.off_after_install}

    @property
    def metapackage(self) -> str:
        return META_PREFIX + self.id

    @property
    def digest(self) -> str:
        return hashlib.sha1(",".join(sorted(self.packages)).encode()).hexdigest()[:10]


FEATURES: dict[str, Feature] = {}


def register(feature: Feature) -> Feature:
    """Called by a module at import time to declare the feature it needs."""
    if not _ID_RE.match(feature.id):
        raise ValueError(f"bad feature id: {feature.id!r}")
    if feature.id in FEATURES:
        raise ValueError(f"feature registered twice: {feature.id}")
    if not feature.packages:
        raise ValueError(f"feature {feature.id} has no packages")
    for pkg in feature.packages:
        if not _PKG_RE.match(pkg):
            raise ValueError(f"feature {feature.id}: bad package name {pkg!r}")
    FEATURES[feature.id] = feature
    return feature


# --- Package state ---

def _query_packages(names) -> dict:
    """{name: version} for the given packages that are fully installed."""
    names = sorted(set(names))
    if not names:
        return {}
    # rc is 1 when some names are unknown; the known ones are still printed
    r = subprocess.run(
        ["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n", *names],
        capture_output=True, text=True,
    )
    installed = {}
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[1].startswith("ii"):
            installed[parts[0]] = parts[2]
    return installed


def _installed_packages(refresh=False) -> dict:
    with _status_lock:
        if refresh or time.time() - _status_cache["at"] > _STATUS_TTL:
            names = [p for f in FEATURES.values() for p in (*f.packages, f.metapackage)]
            _status_cache["pkgs"] = _query_packages(names)
            _status_cache["at"] = time.time()
            if refresh:
                _reason_cache.clear()
        return _status_cache["pkgs"]


def feature_status(feature: Feature, refresh=False) -> dict:
    """
    state is one of:
      installed  the metapackage is installed and current
      outdated   the metapackage is installed but the package list changed,
                 or update_reason says installing again would change things
      external   every package is there, installed outside ThothNAS
      missing    some packages are not installed
    reason says why an outdated feature should be updated.
    """
    pkgs = _installed_packages(refresh)
    missing = [p for p in feature.packages if p not in pkgs]
    meta = pkgs.get(feature.metapackage)
    reason = ""
    if meta:
        if missing:
            reason = _("missing %(packages)s", packages=", ".join(missing))
        elif meta.partition("+")[2] != feature.digest:
            reason = _("its package list changed")
        elif feature.update_reason:
            reason = _cached_reason(feature, "update", feature.update_reason, refresh)
        state = "outdated" if reason else "installed"
    else:
        state = "missing" if missing else "external"
    return {"state": state, "missing": missing, "reason": reason}


# --- Containers ---

# systemd-detect-virt's names, as the UI says them
_CONTAINER_NAMES = {"lxc": N_("an LXC container"), "lxc-libvirt": N_("an LXC container"),
                    "docker": N_("a Docker container"), "podman": N_("a Podman container"),
                    "systemd-nspawn": N_("a systemd-nspawn container"), "openvz": N_("an OpenVZ container"),
                    "wsl": "WSL"}


@functools.lru_cache(maxsize=1)
def container() -> str:
    """The kind of container ThothNAS runs in ("lxc", "docker", ...), or ""
    on a real machine or in a VM."""
    try:
        r = subprocess.run(["systemd-detect-virt", "--container"], capture_output=True, text=True, timeout=10)
        kind = r.stdout.strip()
        return "" if kind in ("", "none") else kind
    except (OSError, subprocess.TimeoutExpired):
        # No systemd, as in most Docker containers
        return "docker" if os.path.exists("/.dockerenv") else "podman" if os.path.exists("/run/.containerenv") else ""


def container_name() -> str:
    """ "an LXC container" and the like, or "" outside a container."""
    kind = container()
    if not kind:
        return ""
    return _(_CONTAINER_NAMES[kind]) if kind in _CONTAINER_NAMES else _("a container (%(kind)s)", kind=kind)


# --- Architecture ---

# 32-bit ARM (Helios4, ODROID-HC1/XU4, Raspberry Pi 2...): good for file
# sharing, but its kernels can't host VMs and it's too small for ZFS
ARM32 = ("armhf", "armel")


@functools.lru_cache(maxsize=1)
def dpkg_arch() -> str:
    """The system's Debian architecture (armhf, arm64...), or "" if dpkg can't say."""
    try:
        return subprocess.run(["dpkg", "--print-architecture"], capture_output=True,
                              text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def not_on_arm32(why: str) -> Callable[[], str]:
    """A Feature's unavailable check that refuses it on 32-bit ARM, saying why."""
    return lambda: f"it isn't offered on 32-bit ARM systems: {why}" if dpkg_arch() in ARM32 else ""


def _container_reason(feature: Feature) -> str:
    where = container_name()
    if not where:
        return ""
    if feature.host_only:
        return _("ThothNAS is running in %(where)s, and %(feature)s needs %(what)s",
                 where=where, feature=feature.text("name"), what=feature.text("host_only"))
    if feature.needs_device and not os.path.exists(feature.needs_device):
        return _("ThothNAS is running in %(where)s, and %(feature)s needs %(device)s, which the host hasn't passed in",
                 where=where, feature=feature.text("name"), device=feature.needs_device)
    return ""


def unavailable_reason(feature: Feature) -> str:
    """Why a feature that isn't installed can't be installed here, or ""."""
    if not (feature.unavailable or ((feature.host_only or feature.needs_device) and container())):
        return ""
    if feature_status(feature)["state"] != "missing":
        return ""
    return _container_reason(feature) or (
        _cached_reason(feature, "unavailable", feature.unavailable) if feature.unavailable else "")


def is_installed(feature_id: str) -> bool:
    """True when the feature's section can be used: its ready check, or else
    every package installed, however they got there."""
    feature = FEATURES[feature_id]
    if feature.ready:
        return feature.ready()
    return not feature_status(feature)["missing"]


def added(feature_id: str) -> bool:
    """True when ThothNAS installed the feature (its metapackage is there),
    as opposed to its packages just being on the system."""
    return feature_status(FEATURES[feature_id])["state"] in ("installed", "outdated")


def guard_blueprint(bp: Blueprint, feature_id: str, page_also: tuple = (), api_only: bool = False):
    """Put a whole section behind its feature: while it isn't installed, the
    section's pages show an install card and its API answers 409, rather
    than failing on missing commands. Features in page_also have a tab on
    the section's page, so it opens when one of them is installed. With
    api_only the page always opens: it leads to a tab with its own install card."""
    @bp.before_request
    def _feature_guard():
        # Logged-out requests go on to login_required's redirect
        if not session.get("username") or is_installed(feature_id):
            return None
        feature = FEATURES[feature_id]
        if "/api/" not in request.path and (api_only or any(is_installed(f) for f in page_also)):
            return None
        if "/api/" in request.path:
            return jsonify({"error": _("%(name)s is not installed. Install it from the Features page.",
                                       name=feature.text("name")), "feature": feature_id}), 409
        return render_template("features/missing.html", feature=feature,
                               status=feature_status(feature, refresh=True),
                               unavailable=unavailable_reason(feature)), 200


def requires_feature(feature_id: str):
    """Route decorator: answer 409 instead of failing when the feature is missing."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if not is_installed(feature_id):
                name = FEATURES[feature_id].text("name")
                return jsonify({"error": _("%(name)s is not installed. Install it from the Features page.", name=name),
                                "feature": feature_id}), 409
            return fn(*args, **kwargs)
        return wrapper
    return deco


def _autoremove_set(*extra) -> set:
    """Packages a simulated 'apt-get autoremove [extra...]' would remove."""
    r = subprocess.run(
        ["apt-get", "-s", "autoremove", *extra],
        capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"},
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or "apt-get simulation failed")
    return {line.split()[1] for line in r.stdout.splitlines() if line.startswith("Remv ")}


def removal_plan(feature: Feature) -> list:
    """The packages uninstalling the feature removes, besides its metapackage.

    Only what apt would autoremove because the metapackage is gone: packages
    that were already orphaned before, that were installed by hand, or that
    something else still depends on or recommends, are not touched.
    """
    before = _autoremove_set()
    after = _autoremove_set(feature.metapackage)
    return sorted(after - before - {feature.metapackage})


def _kept(feature: Feature, removed) -> list:
    """The feature's own packages that stay installed after an uninstall."""
    installed = _installed_packages()
    return [p for p in feature.packages if p in installed and p not in removed]


def _in_use_error(feature: Feature):
    """A 409 response when the feature isn't ThothNAS's to remove, or can't be removed now."""
    if feature_status(feature, refresh=True)["state"] not in ("installed", "outdated"):
        return jsonify({"error": _("%(name)s was not installed by ThothNAS", name=feature.text("name"))}), 409
    reason = feature.in_use() if feature.in_use else ""
    if reason:
        return jsonify({"error": _("%(name)s can't be uninstalled: %(reason)s",
                                   name=feature.text("name"), reason=reason)}), 409
    return None


def _feature_or_404(feature_id):
    feature = FEATURES.get(feature_id)
    if not feature:
        return None, (jsonify({"error": _("no such feature")}), 404)
    return feature, None


def _hook_vars(feature: Feature) -> dict:
    ansible_dir = get_ansible_dir()
    extra = feature.hook_vars() if callable(feature.hook_vars) else feature.hook_vars
    hooks = {**extra, "thothnas_bin": BIN_DIR}
    for name in ("pre_install", "post_install", "post_uninstall"):
        path = getattr(feature, name)
        if path:
            hooks[name] = os.path.join(ansible_dir, path)
    return hooks


def _meta_version(feature: Feature) -> str:
    """Keeps the installed version when the package list is the same (a
    repair), else one higher than it so apt takes it as an upgrade."""
    installed = _query_packages([feature.metapackage]).get(feature.metapackage, "")
    n, _sep, digest = installed.partition("+")
    if digest == feature.digest:
        return installed
    return f"{int(n) + 1 if n.isdigit() else 1}+{feature.digest}"


def _install_vars(feature: Feature, fresh=False) -> dict:
    # fresh_install: post_install hooks only turn services off on a first
    # install, not when an update or repair runs over one the user set up
    return {
        "fresh_install": fresh,
        "feature_id": feature.id,
        "feature_name": feature.name,
        "metapackage": feature.metapackage,
        "meta_version": _meta_version(feature),
        "packages": feature.packages,
        "services": feature.services,
        "install_recommends": feature.install_recommends,
        **_hook_vars(feature),
    }


def update_in_task(feature: Feature, task, note=None) -> int:
    """Install (or update) the feature inside another task, e.g. before a
    kernel removal its old packages would block. Returns the exit code."""
    if not _action_lock.acquire(blocking=False):
        task.write("Another feature is being installed or removed; try again when it finishes.\n")
        return 1
    try:
        if note is None:
            note = f"Updating the {feature.name} feature first: {feature_status(feature, refresh=True)['reason']}"
        task.write(note + "\n")
        res = run_playbook("features/install.yml", extra_vars=_install_vars(feature),
                           on_output=task.write, timeout=3600)
        if res["stderr"].strip():
            task.write(res["stderr"])
        return res["rc"]
    finally:
        _installed_packages(refresh=True)
        _action_lock.release()


def install_in_task(feature: Feature, task) -> int:
    """Install the feature as a first install, inside another task (a
    configuration restore). Returns the exit code."""
    reason = unavailable_reason(feature)
    if reason:
        task.write(f"{feature.name} can't be installed here: {reason}\n")
        return 1
    if not _action_lock.acquire(blocking=False):
        task.write("Another feature is being installed or removed; try again when it finishes.\n")
        return 1
    try:
        res = run_playbook("features/install.yml", extra_vars=_install_vars(feature, fresh=True),
                           on_output=task.write, timeout=3600)
        if res["stderr"].strip():
            task.write(res["stderr"])
        return res["rc"]
    finally:
        _installed_packages(refresh=True)
        _action_lock.release()


def _run_action(title, playbook, extra_vars, feature_id=None):
    """Run a feature playbook as a task. With feature_id, a success puts the
    feature's sidebar entry back to its default for whoever started it, so
    installing shows it (even if they hid it before) and uninstalling hides it."""
    if not _action_lock.acquire(blocking=False):
        return jsonify({"error": _("another feature is being installed or removed")}), 409
    username = session.get("username")

    def job(task):
        res = {"rc": 1}
        try:
            res = run_playbook(playbook, extra_vars=extra_vars, on_output=task.write, timeout=3600)
            if res["stderr"].strip():
                task.write(res["stderr"])
            return res["rc"]
        finally:
            _installed_packages(refresh=True)
            _action_lock.release()
            if feature_id and res["rc"] == 0:
                _reset_sidebar_item(username, feature_id)

    try:
        return task_response(start_task(title, job))
    except Exception:
        _action_lock.release()
        raise


# --- One-off migration ---

# Older ThothNAS packages depended on or recommended these, so apt may have
# them marked as automatically installed. Once an upgrade drops them from the
# package they would be orphaned and gone at the next autoremove, so they are
# marked manual unless their feature's metapackage holds them. Done here
# rather than in postinst: apt holds its lock during postinst and rewrites
# the auto/manual marks when it finishes.
LEGACY_DEPS = {"wireguard": ["wireguard-tools", "qrencode"], "borgbackup": ["borgbackup"],
               "mergerfs": ["mergerfs"], "nfs": ["nfs-kernel-server"]}
LEGACY_MARKER = "/etc/thothnas/.legacy-deps-kept"
_APT_LOCK = "/var/lib/dpkg/lock-frontend"


def _apt_busy() -> bool:
    try:
        with open(_APT_LOCK, "w") as f:
            fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(f, fcntl.LOCK_UN)
        return False
    except OSError:
        return True


def _keep_legacy_deps():
    installed = _query_packages(
        [p for pkgs in LEGACY_DEPS.values() for p in pkgs] + [META_PREFIX + f for f in LEGACY_DEPS])
    keep = [p for fid, pkgs in LEGACY_DEPS.items() if META_PREFIX + fid not in installed
            for p in pkgs if p in installed]
    if keep:
        r = subprocess.run(["apt-mark", "manual", *keep], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip())
        logger.info(f"Marked as manually installed so they are not autoremoved: {', '.join(keep)}")


def start_legacy_migration():
    """Run _keep_legacy_deps once, when apt is idle (the upgrade that
    restarted us may still be running)."""
    if os.path.exists(LEGACY_MARKER):
        return

    def run():
        for _try in range(60):
            time.sleep(30)
            if _apt_busy():
                continue
            try:
                _keep_legacy_deps()
                os.makedirs(os.path.dirname(LEGACY_MARKER), exist_ok=True)
                open(LEGACY_MARKER, "w").close()
                return
            except Exception as e:
                logger.warning(f"Keeping legacy dependencies failed, will retry: {e}")
        logger.error("Gave up marking legacy dependencies as manually installed")

    threading.Thread(target=run, daemon=True).start()


# --- Default features ---

# Installed once, on a fresh install of the package, as ordinary features so
# they can be uninstalled like any other. SFTP shares SSH's openssh-server but
# isn't one of them, so its sidebar entry stays hidden until it's added.
DEFAULT_FEATURES = ("ssh", "samba")
# postinst creates it on a first install (not an upgrade)
DEFAULTS_MARKER = "/var/lib/thothnas/default-features-pending"


def start_default_features():
    """Install DEFAULT_FEATURES in a task once apt is idle (the install that
    started us is still running)."""
    if not os.path.exists(DEFAULTS_MARKER):
        return

    def job(task):
        rc = 0
        for fid in DEFAULT_FEATURES:
            feature = FEATURES.get(fid)
            if not feature or added(fid) or unavailable_reason(feature):
                continue
            task.write(f"Installing {feature.name}\n")
            rc = install_in_task(feature, task) or rc
        return rc

    def run():
        for _try in range(180):
            time.sleep(10)
            if _apt_busy():
                continue
            try:
                os.remove(DEFAULTS_MARKER)
            except FileNotFoundError:
                return
            start_task("Install the default features", job)
            return
        logger.error("Gave up installing the default features: apt stayed busy")

    threading.Thread(target=run, daemon=True).start()


# --- Sidebar ---

# Sidebar entries named other than their feature
_NAV_ITEMS = {"docker": "compose", "timeshift": "sysbackup"}


def _reset_sidebar_item(username, feature_id):
    item = _NAV_ITEMS.get(feature_id, feature_id)
    try:
        prefs = get_prefs(username)
        updates = {}
        for key in ("sidebar-hidden", "sidebar-shown"):
            items = prefs.get(key) or []
            if item in items:
                rest = [i for i in items if i != item]
                updates[key] = rest or None
        if updates:
            set_prefs(username, updates)
    except Exception as e:
        logger.warning(f"Could not reset the sidebar entry {item} for {username}: {e}")

@features_bp.app_context_processor
def inject_features():
    """installed(id) for templates (unknown ids count as installed), and how
    many features aren't installed for the Features link."""
    cache = {}

    def installed(fid):
        if fid not in cache:
            cache[fid] = fid not in FEATURES or is_installed(fid)
        return cache[fid]

    def nav_feature(*fids):
        """A sidebar entry's feature attributes. Only features ThothNAS
        installed are shown by default; one whose packages were already on
        the system works but waits to be shown (data-optin), like one that
        isn't installed (data-missing)."""
        attrs = f' data-feature="{escape(fids[0])}"'
        if not any(installed(f) for f in fids):
            attrs += " data-missing data-optin"
        elif not any(f not in FEATURES or added(f) for f in fids):
            attrs += " data-optin"
        return Markup(attrs)

    return {"installed": installed, "nav_feature": nav_feature, "container_notice": container_notice,
            "missing_feature_count": lambda: sum(1 for fid in FEATURES
                                                 if not installed(fid) and not unavailable_reason(FEATURES[fid]))}


# Pages that need the host, by blueprint, for the notice at their top
_HOST_PAGES = {
    "features": N_("Features that need the host's disks or kernel can't be installed here; each one says why."),
    "filesystems": N_("Formatting, partitioning, checking and SMART need the disks themselves, which belong to "
                      "the host. Folders the host passes in still show here."),
    "hardware": N_("This shows the host's processor and memory, but only the disks and network ports passed in."),
    "disks": N_("Only the disks passed in show here."),
    "kernel": N_("The kernel belongs to the host: a kernel installed here is never booted."),
    "nvmet": N_("NVMe over TCP runs in the kernel, which belongs to the host, so it can't be set up from here."),
    "tempmon": N_("Temperature sensors usually belong to the host, so readings here may be missing."),
}


def container_notice() -> str:
    """The notice for the current page when ThothNAS runs in a container."""
    where = container_name()
    if not where:
        return ""
    if request.endpoint == "dashboard" and container() in ("docker", "podman"):
        return _("ThothNAS is running in %(where)s. It's meant for the machine itself or a virtual machine; "
                 "most of it can't work here.", where=where)
    text = _HOST_PAGES.get(request.blueprint or "")
    return _("ThothNAS is running in %(where)s. %(text)s", where=where, text=_(text)) if text else ""


# --- Page ---

@features_bp.route("/")
@login_required
def index():
    return render_template("features/index.html")


@features_bp.route("/api/features")
@login_required
def list_features():
    _installed_packages(refresh=True)
    out = []
    for f in sorted(FEATURES.values(), key=lambda f: (f.section, f.name.lower())):
        out.append({
            "id": f.id, "name": f.text("name"), "description": f.text("description"),
            "section": f.text("section"), "icon": f.icon, "packages": f.packages,
            "needs_reboot": f.needs_reboot, "install_note": f.text("install_note"), "lives_on": f.text("lives_on"),
            "unavailable": unavailable_reason(f),
            # Whether its section works, which can be without every package (Docker from docker.io)
            "usable": is_installed(f.id),
            **feature_status(f),
        })
    return jsonify(out)


@features_bp.route("/api/features/<feature_id>/install", methods=["POST"])
@login_required
def install_feature(feature_id):
    feature, err = _feature_or_404(feature_id)
    if err:
        return err
    fresh = feature_status(feature, refresh=True)["state"] == "missing"
    reason = unavailable_reason(feature)
    if reason:
        return jsonify({"error": _("%(name)s can't be installed here: %(reason)s",
                                   name=feature.text("name"), reason=reason)}), 409
    return _run_action(f"Install {feature.name}", "features/install.yml", _install_vars(feature, fresh),
                       feature_id=feature.id)


@features_bp.route("/api/features/<feature_id>/repair", methods=["POST"])
@login_required
def repair_feature(feature_id):
    """Install again over an installed feature: puts back missing packages and
    enables and starts its services, without touching its settings."""
    feature, err = _feature_or_404(feature_id)
    if err:
        return err
    if feature_status(feature, refresh=True)["state"] not in ("installed", "outdated"):
        return jsonify({"error": _("%(name)s is not installed", name=feature.text("name"))}), 409
    return _run_action(f"Repair {feature.name}", "features/install.yml", _install_vars(feature))


@features_bp.route("/api/features/<feature_id>/removal-plan")
@login_required
def get_removal_plan(feature_id):
    feature, err = _feature_or_404(feature_id)
    if err:
        return err
    err = _in_use_error(feature)
    if err:
        return err
    try:
        packages = removal_plan(feature)
        return jsonify({"packages": packages, "kept": _kept(feature, packages)})
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500


@features_bp.route("/api/features/<feature_id>/uninstall", methods=["POST"])
@login_required
def uninstall_feature(feature_id):
    feature, err = _feature_or_404(feature_id)
    if err:
        return err
    err = _in_use_error(feature)
    if err:
        return err
    # Worked out again here rather than trusting what the page was shown
    try:
        packages = removal_plan(feature)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 500
    return _run_action(f"Uninstall {feature.name}", "features/uninstall.yml", {
        "feature_id": feature.id,
        "metapackage": feature.metapackage,
        "remove_packages": packages,
        **_hook_vars(feature),
    }, feature_id=feature.id)
