#!/usr/bin/env python3
"""
ThothNAS
A Flask-based NAS management dashboard using SQLite and Ansible.
Auth: PAM login (administrators are the allowed group, other login accounts
are regular users, see auth.py), plus HMAC token auto-login.
"""

import functools
import hashlib
import os
import sys
import logging
import shutil
import subprocess
import threading
import time
import psutil
from pathlib import Path

from flask import Flask, render_template, redirect, request, url_for, session, jsonify, got_request_exception
from flask.sessions import SecureCookieSessionInterface
from flask_socketio import SocketIO

# Setup logging early
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
LOG_FILE = "/var/log/thothnas.log"
# Readable by root only: it holds the names people tried at the login,
# sometimes a password typed in the wrong box. Earlier versions left it 0644.
try:
    os.close(os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640))
    os.chmod(LOG_FILE, 0o640)
except OSError:
    pass
logging.basicConfig(
    level=logging.INFO,
    format=LOG_FORMAT,
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(sys.stderr),
    ],
)
for lib in ("werkzeug", "engineio", "socketio"):
    logging.getLogger(lib).setLevel(logging.WARNING)

logger = logging.getLogger(__name__)

from config import load_config
from auth import auth_bp, login_required, auto_login_via_hmac, check_access, check_request_source, for_users, \
    is_admin, bearer, check_api_token, check_url_values, token_session
from db import db_bp, init_db
from prefs import get_prefs
from tasks import start_task, task_response, tasks_bp
from appearance import appearance_bp
from features import features_bp, start_default_features, start_legacy_migration
from scheduler import JOB_LOG, sync_cron
from modules.borgbackup import borgbackup_bp
from modules import vmmigrate
from modules.kvm import kvm_bp, end_old_console_bridges, sync_dropins as sync_libvirtd_dropins
from modules.microvm import microvm_bp, sync_conf as sync_microvm_conf
from modules.compose import compose_bp
from modules.mergerfs import mergerfs_bp, sync_units as sync_mergerfs_units
from modules.snapraid import snapraid_bp
from modules.remotemount import remotemount_bp
from modules.luks import luks_bp
from modules.restic import restic_bp
from modules.rsnapshot import rsnapshot_bp
from modules.rsync import rsync_bp
from modules.network import network_bp
from modules.sysbackup import sysbackup_bp
from modules.timeshift import timeshift_bp
from modules import catchup
from modules import idlepower
from modules.anacron import anacron_bp
from modules.avahi import avahi_bp, start_watcher as start_avahi_watcher
from modules.fail2ban import fail2ban_bp
from modules.firewall import firewall_bp, start_watcher as start_firewall_watcher
from modules.iperf3 import iperf3_bp
from modules.disks import disks_bp
from modules.spindown import spindown_bp
from modules.diskbench import diskbench_bp
from modules.ddns import ddns_bp, start_updater as start_ddns
from modules.powersched import powersched_bp
from modules.apitokens import apitokens_bp
from modules.s3 import s3_bp, upgrade_unit as upgrade_s3_unit
from modules.roles import roles_bp, seed_builtin as seed_roles
from modules.nvidia import nvidia_bp
from modules.tempmon import tempmon_bp, start_sampler as start_tempmon
from modules.hardware import hardware_bp
from modules.cpupower import cpupower_bp
from modules.writecache import writecache_bp
from modules.filetools import filetools_bp
from modules.dedupe import dedupe_bp
from modules.cleanup import cleanup_bp
from modules.packages import packages_bp
from modules.aptrepos import aptrepos_bp, repair_own_key
from modules.aptmirror import aptmirror_bp
from modules.sharelinks import sharelinks_bp, start_refresher as start_sharelinks_refresher
from modules.minidlna import minidlna_bp
from modules.sftp import sftp_bp
from modules.ssh import ssh_bp
from modules.tgt import tgt_bp, migrate as migrate_tgt
from modules.nvmet import nvmet_bp
from modules.connections import connections_bp
from modules.samba import samba_bp
from modules.tftp import tftp_bp
from modules.mdadm import mdadm_bp, mask_oneshot
from modules.lvm import lvm_bp
from modules.nut import nut_bp
from modules.clamav import clamav_bp
from modules.scripts import private_scripts, scripts_bp
from modules.wireguard import wireguard_bp
from modules.nfs import nfs_bp
from modules.filesystems import filesystems_bp
from modules.bcachefs import bcachefs_bp
from modules.btrfs import btrfs_bp
from modules.zfs import zfs_bp, migrate_masks as migrate_zfs_masks
from modules.users import users_bp
from modules.terminal import terminal_bp, register_socket_handlers
from modules.filebrowser import filebrowser_bp
from modules.updates import updates_bp
from modules.autoupdate import autoupdate_bp
from modules.settings import settings_bp
from modules.kernel import kernel_bp
from modules.errors import errors_bp, record_request_error, record_exception
from modules.services import services_bp
from modules.processes import processes_bp
from modules.metrics import metrics_bp, start_sampler
from modules.listen import serve_web, start_watcher as start_listen_watcher, write_issue
from modules.configbackup import configbackup_bp
from modules.notifications import notifications_bp, boot_check
from modules.systems import systems_bp, SignedRequests, signed_user
from modules.guide import guide_bp
from modules.twofactor import twofactor_bp
from modules.acme import acme_bp
from modules.iscsi import iscsi_bp
from modules.usbbackup import usbbackup_bp
from modules.cloudsync import cloudsync_bp
from modules import confighistory
from modules.confighistory import confighistory_bp
from modules.proxy import proxy_bp, ProxiedRequests, start_watcher as start_proxy_watcher
from modules import notify
from modules import svc
import i18n

config = load_config()

app = Flask(__name__)
# Signing with the boot ID too ends every login when the system reboots,
# while a restart of the service alone keeps them
try:
    with open("/proc/sys/kernel/random/boot_id") as f:
        _boot_id = f.read().strip()
except OSError:
    _boot_id = ""
app.secret_key = config.secret_key + _boot_id
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = config.use_https
# Another site's form can't post with the login; check_request_source() (auth.py) also
# covers sites that count as the same one (apps on sibling host names)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = max(5, config.session_timeout) * 60


class _SessionInterface(SecureCookieSessionInterface):
    """Pages send X-Background on their own fetches (main.js), so an open tab
    polling for stats doesn't keep the login alive; only use of the page does.
    A request another system signed (modules/systems.py), or one with an API
    token (auth.api_token), is logged in for itself alone: no cookie is read
    or set, and a token that isn't valid logs in no one."""
    def open_session(self, app, request):
        user = signed_user(request.environ)
        if user:
            return self.session_class({"username": user})
        token = token_session(request.environ, request.path)
        if token is not None:
            return self.session_class(token)
        return super().open_session(app, request)

    def save_session(self, app, session, response):
        if signed_user(request.environ) or bearer(request.environ) is not None:
            return
        return super().save_session(app, session, response)

    def should_set_cookie(self, app, session):
        if request.headers.get("X-Background"):
            return session.modified
        return super().should_set_cookie(app, session)


app.session_interface = _SessionInterface()
i18n.init_app(app)

# manage_session=False makes socket handlers read the Flask cookie session;
# the managed copy never sees the login, so the terminal namespace rejected
# every connection. No cors_allowed_origins: Engine.IO then takes only
# connections from ThothNAS's own address, never another site's pages.
socketio = SocketIO(app, async_mode="threading", manage_session=False)
# Outside Socket.IO's middleware, so the terminal checks signed requests too
app.wsgi_app = SignedRequests(app.wsgi_app)
# Outermost: the client's address behind the reverse proxy, for every check after
app.wsgi_app = ProxiedRequests(app.wsgi_app)

# Register blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(db_bp, url_prefix="/db")
app.register_blueprint(tasks_bp, url_prefix="/tasks")
app.register_blueprint(appearance_bp)
app.register_blueprint(borgbackup_bp, url_prefix="/borgbackup")
app.register_blueprint(kvm_bp, url_prefix="/kvm")
app.register_blueprint(microvm_bp, url_prefix="/microvm")
app.register_blueprint(compose_bp, url_prefix="/compose")
app.register_blueprint(mergerfs_bp, url_prefix="/mergerfs")
app.register_blueprint(snapraid_bp, url_prefix="/snapraid")
app.register_blueprint(remotemount_bp, url_prefix="/remotemount")
app.register_blueprint(luks_bp, url_prefix="/luks")
app.register_blueprint(restic_bp, url_prefix="/restic")
app.register_blueprint(rsnapshot_bp, url_prefix="/rsnapshot")
app.register_blueprint(rsync_bp, url_prefix="/rsync")
app.register_blueprint(network_bp, url_prefix="/network")
app.register_blueprint(sysbackup_bp, url_prefix="/sysbackup")
app.register_blueprint(timeshift_bp, url_prefix="/timeshift")
app.register_blueprint(anacron_bp, url_prefix="/anacron")
app.register_blueprint(fail2ban_bp, url_prefix="/fail2ban")
app.register_blueprint(firewall_bp, url_prefix="/firewall")
app.register_blueprint(iperf3_bp, url_prefix="/iperf3")
app.register_blueprint(avahi_bp, url_prefix="/avahi")
app.register_blueprint(disks_bp, url_prefix="/disks")
app.register_blueprint(spindown_bp, url_prefix="/spindown")
app.register_blueprint(diskbench_bp, url_prefix="/diskbench")
app.register_blueprint(ddns_bp, url_prefix="/ddns")
app.register_blueprint(powersched_bp, url_prefix="/powersched")
app.register_blueprint(apitokens_bp, url_prefix="/apitokens")
app.register_blueprint(s3_bp, url_prefix="/s3")
app.register_blueprint(roles_bp, url_prefix="/roles")
app.register_blueprint(nvidia_bp, url_prefix="/nvidia")
app.register_blueprint(tempmon_bp, url_prefix="/tempmon")
app.register_blueprint(hardware_bp, url_prefix="/hardware")
app.register_blueprint(cpupower_bp, url_prefix="/cpupower")
app.register_blueprint(writecache_bp, url_prefix="/writecache")
app.register_blueprint(filetools_bp, url_prefix="/filetools")
app.register_blueprint(dedupe_bp, url_prefix="/dedupe")
app.register_blueprint(cleanup_bp, url_prefix="/cleanup")
app.register_blueprint(packages_bp, url_prefix="/packages")
app.register_blueprint(aptrepos_bp, url_prefix="/aptrepos")
app.register_blueprint(aptmirror_bp, url_prefix="/aptmirror")
app.register_blueprint(sharelinks_bp, url_prefix="/sharelinks")
app.register_blueprint(minidlna_bp, url_prefix="/minidlna")
app.register_blueprint(sftp_bp, url_prefix="/sftp")
app.register_blueprint(ssh_bp, url_prefix="/ssh")
app.register_blueprint(tgt_bp, url_prefix="/tgt")
app.register_blueprint(nvmet_bp, url_prefix="/nvmet")
app.register_blueprint(connections_bp, url_prefix="/connections")
app.register_blueprint(samba_bp, url_prefix="/samba")
app.register_blueprint(tftp_bp, url_prefix="/tftp")
app.register_blueprint(mdadm_bp, url_prefix="/mdadm")
app.register_blueprint(lvm_bp, url_prefix="/lvm")
app.register_blueprint(nut_bp, url_prefix="/nut")
app.register_blueprint(clamav_bp, url_prefix="/clamav")
app.register_blueprint(scripts_bp, url_prefix="/scripts")
app.register_blueprint(wireguard_bp, url_prefix="/wireguard")
app.register_blueprint(nfs_bp, url_prefix="/nfs")
app.register_blueprint(filesystems_bp, url_prefix="/filesystems")
app.register_blueprint(bcachefs_bp, url_prefix="/bcachefs")
app.register_blueprint(btrfs_bp, url_prefix="/btrfs")
app.register_blueprint(zfs_bp, url_prefix="/zfs")
app.register_blueprint(users_bp, url_prefix="/users")
app.register_blueprint(terminal_bp, url_prefix="/terminal")
app.register_blueprint(filebrowser_bp, url_prefix="/filebrowser")
app.register_blueprint(updates_bp, url_prefix="/updates")
app.register_blueprint(autoupdate_bp, url_prefix="/autoupdate")
app.register_blueprint(settings_bp, url_prefix="/settings")
app.register_blueprint(kernel_bp, url_prefix="/kernel")
app.register_blueprint(features_bp, url_prefix="/features")
app.register_blueprint(errors_bp, url_prefix="/errors")
app.register_blueprint(services_bp, url_prefix="/services")
app.register_blueprint(processes_bp, url_prefix="/processes")
app.register_blueprint(metrics_bp, url_prefix="/api/system")
app.register_blueprint(configbackup_bp, url_prefix="/configbackup")
app.register_blueprint(notifications_bp, url_prefix="/notifications")
app.register_blueprint(systems_bp, url_prefix="/systems")
app.register_blueprint(guide_bp, url_prefix="/guide")
app.register_blueprint(twofactor_bp, url_prefix="/twofactor")
app.register_blueprint(acme_bp, url_prefix="/acme")
app.register_blueprint(iscsi_bp, url_prefix="/iscsi")
app.register_blueprint(usbbackup_bp, url_prefix="/usbbackup")
app.register_blueprint(cloudsync_bp, url_prefix="/cloudsync")
app.register_blueprint(confighistory_bp, url_prefix="/confighistory")
app.register_blueprint(proxy_bp, url_prefix="/proxy")
app.after_request(record_request_error)
got_request_exception.connect(record_exception, app)

register_socket_handlers(socketio)


# First of all: another site's requests and signed-out logins; then API tokens that aren't valid
app.before_request(check_request_source)
app.before_request(check_api_token)
app.before_request(check_url_values)


@app.before_request
def handle_hmac_login():
    result = auto_login_via_hmac()
    if result is not None:
        return result


# After the HMAC login, so a link that logs in is checked too
app.before_request(check_access)
app.before_request(idlepower.note_request)
# After the access check: only an administrator's changes are recorded
app.before_request(confighistory.before_request)
app.teardown_request(confighistory.teardown_request)


@app.context_processor
def inject_is_admin():
    admin = is_admin()
    # Marks the power button while an update waits for a restart
    return {"is_admin": admin, "os_name": _os_name(),
            "restart_needed": svc.restart_needed() if admin else {"needed": False, "packages": []}}


@functools.cache
def _os_name() -> str:
    """The release, named in the text Ask AI hands to an AI chat."""
    name = ""
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    name = line.partition("=")[2].strip().strip('"')
                    break
    except OSError:
        pass
    # DietPi's os-release is Debian's
    dietpi = svc.dietpi()
    return f"{dietpi} ({name})" if dietpi and name else dietpi or name


_asset_versions = {}


@app.url_defaults
def _static_version(endpoint, values):
    """Static URLs carry a fingerprint of the file, so browsers may keep them
    for good and still fetch a changed file at once after an update."""
    if endpoint != "static" or "filename" not in values or "v" in values:
        return
    path = os.path.join(app.static_folder, values["filename"])
    try:
        st = os.stat(path)
    except OSError:
        return
    key = (st.st_mtime_ns, st.st_size)
    cached = _asset_versions.get(path)
    if not cached or cached[0] != key:
        with open(path, "rb") as f:
            cached = (key, hashlib.sha1(f.read()).hexdigest()[:10])
        _asset_versions[path] = cached
    values["v"] = cached[1]


FRAMED = {"terminal.console", "kvm.novnc_file", "kvm.spice_page"}


@app.after_request
def set_security_headers(response):
    # The terminal's and VMs' consoles are shown in a dialog on other ThothNAS
    # pages, so only ThothNAS itself may frame them; nothing else can be framed
    # at all. Another system's console comes through systems.proxy with its own header.
    framed = request.endpoint in FRAMED or (
        request.endpoint == "systems.proxy" and response.headers.get("X-Frame-Options") == "SAMEORIGIN")
    response.headers["X-Frame-Options"] = "SAMEORIGIN" if framed else "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Links out don't tell other sites the NAS's address; no other site's window
    # keeps a handle on ours, or loads our files into its pages
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    # The old XSS filter is gone from browsers, and where left it leaks (XS-Leaks)
    response.headers["X-XSS-Protection"] = "0"
    if request.endpoint in ("static", "i18n_catalog"):
        # A fingerprinted URL never changes; anything else is checked each time (304s)
        response.headers["Cache-Control"] = ("public, max-age=31536000, immutable" if request.args.get("v")
                                             else "no-cache")
    elif request.endpoint == "systems.proxy" and "immutable" in response.headers.get("Cache-Control", ""):
        pass  # another system's fingerprinted static file, as that system sent it
    else:
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


@app.route("/")
@login_required
@for_users
def dashboard():
    if not is_admin():
        from modules.filebrowser import user_roots
        return render_template("dashboard_user.html", roots=user_roots(session["username"], with_space=True))
    layout = get_prefs(session.get("username")).get("dashboard") or {}
    return render_template("dashboard.html", username=session.get("username"), layout=layout)


_cpu_last = [None]


def _cpu_percent() -> float:
    """CPU use since the last call, without waiting: a baseline of its own,
    as psutil's would also move the metrics sampler's."""
    def now():
        t = psutil.cpu_times()
        # guest time is counted in user and nice already
        total = sum(t) - getattr(t, "guest", 0) - getattr(t, "guest_nice", 0)
        return t.idle + getattr(t, "iowait", 0), total
    last = _cpu_last[0]
    if not last:
        # The first call: a short sample of its own
        last = now()
        time.sleep(0.2)
    idle, total = _cpu_last[0] = now()
    if total <= last[1]:
        return 0.0
    return round(max(0.0, min(100.0, 100 * (1 - (idle - last[0]) / (total - last[1])))), 1)


@app.route("/api/system/stats")
@login_required
def system_stats():
    try:
        cpu = _cpu_percent()
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        load = os.getloadavg()
        uptime_seconds = None
        try:
            with open("/proc/uptime") as f:
                uptime_seconds = int(float(f.read().split()[0]))
        except Exception:
            pass
        return jsonify({
            "cpu_percent": cpu,
            "mem_total": mem.total,
            "mem_used": mem.used,
            "mem_percent": mem.percent,
            "disk_total": disk.total,
            "disk_used": disk.used,
            "disk_percent": disk.percent,
            "load_1": load[0],
            "load_5": load[1],
            "load_15": load[2],
            "uptime_seconds": uptime_seconds,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/about")
@login_required
@for_users
def about():
    # Asked for only when the About window opens: the version comes from dpkg
    from modules.configbackup import thothnas_version
    import platform
    return jsonify({"version": thothnas_version(), "os": _os_name(),
                    "kernel": platform.release()})


@app.route("/api/system/power", methods=["POST"])
@login_required
def system_power():
    d = request.get_json(silent=True) or {}
    action = d.get("action")
    if action not in ("reboot", "poweroff"):
        return jsonify({"error": i18n.gettext("action must be reboot or poweroff")}), 400
    if not shutil.which("systemctl"):
        return jsonify({"error": i18n.gettext("this system can't be restarted from here (no systemd)")}), 400
    if d.get("update"):
        from modules import dietpi
        from modules.updates import power_update_running, update_then_power
        if power_update_running():
            return jsonify({"error": i18n.gettext("updates are already being installed before a restart or shutdown")}), 409
        if dietpi.running():
            return jsonify({"error": i18n.gettext("DietPi is being updated")}), 409
        logger.info("update then %s requested by %s", action, session.get("username"))
        title = "Install updates, then " + ("restart" if action == "reboot" else "shut down")
        return task_response(start_task(title, lambda task: update_then_power(task, action)))
    logger.info("%s requested by %s", action, session.get("username"))
    # Delayed so this reply reaches the browser before the server is stopped
    threading.Timer(2, subprocess.run, args=(["systemctl", action],)).start()
    return jsonify({"ok": True})


@app.route("/api/system/services")
@login_required
def system_services():
    from modules.services import dashboard_services
    return jsonify(dashboard_services())


if __name__ == "__main__":
    # What the start rewrites goes in the config history under its own name
    with confighistory.recording("ThothNAS started", "startup"):
        init_db()
        seed_roles()
        sync_cron()
        sync_microvm_conf()
        sync_mergerfs_units()
        # Pools made outside ThothNAS, and installs from before it wrote these
        try:
            sync_libvirtd_dropins()
        except OSError:
            logger.exception("writing libvirtd's drop-ins")
    # Job logs name the files copied: root and adm only, the jobs log made now so
    # cron's >> doesn't make it readable by all, and those left so by older versions
    svc.private_log(JOB_LOG)
    svc.private_logs()
    # Scripts often hold passwords; older versions left them readable by all
    private_scripts()
    # Arrays made before this was done (it also runs when they change)
    mask_oneshot()
    # Here too, so a package upgrade that took the key away (its restart
    # brings the server here) puts it back before apt runs on its own
    if msg := repair_own_key():
        logger.warning(msg.strip())
    start_legacy_migration()
    start_default_features()
    start_sampler()
    start_tempmon()
    boot_check()
    try:
        migrate_zfs_masks()
    except Exception:
        logger.exception("converting ZFS key unit masks")
    try:
        migrate_tgt()
    except Exception:
        logger.exception("choosing the iSCSI backend and converting CHAP lines")
    notify.start()
    ssl_ctx = None
    if config.use_https and config.ssl_cert and config.ssl_key:
        ssl_ctx = svc.tls_context(config.ssl_cert, config.ssl_key)

    start_listen_watcher()
    start_firewall_watcher()
    start_proxy_watcher()
    start_ddns()
    start_avahi_watcher()
    catchup.start()
    idlepower.start()
    start_sharelinks_refresher()
    upgrade_s3_unit()
    end_old_console_bridges()
    vmmigrate.start()
    write_issue(config)
    if config.interfaces:
        logger.info(f"Starting ThothNAS on {config.interfaces} (and loopback), port {config.port}")
        serve_web(app, config.interfaces.split(), config.port, ssl_ctx)
    else:
        logger.info(f"Starting ThothNAS on {config.host}:{config.port}")
        socketio.run(
            app,
            host=config.host,
            port=config.port,
            ssl_context=ssl_ctx,
            use_reloader=False,
            allow_unsafe_werkzeug=True,
        )
