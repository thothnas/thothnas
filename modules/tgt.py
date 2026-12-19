#!/usr/bin/env python3
"""iSCSI targets: disks, volumes or image files offered to other machines
as block devices, served by tgt or by LIO, the kernel's own target
(modules/lio.py). The setting "backend" is tgt (the default), lio or auto,
which is tgt unless only LIO can run. LIO stays a choice of its own until it
has proven itself: taking down a target whose initiator logged in again
after an earlier change crashed Debian 13's kernel. Both backends' packages
come with the feature, so switching installs nothing.

CHAP logins are fields of their own, which both backends write in their
way; the extra options are tgt's own lines. LIO allows initiators by name
only, so addresses (and extra options) are refused while it's chosen.

With tgt, each enabled target is /etc/tgt/conf.d/thothnas-<id>.conf; changes are
applied with tgt's reload (tgt-admin --update), which leaves initiators of
unchanged targets connected. That reload also skips every target with an
initiator connected, so a target turned off, deleted or changed has its
initiators disconnected first (they reconnect by themselves to a changed
one). Disks are kept by their by-id names. Image files are sparse and only
ever grow.
"""

import ipaddress
import os
import re
import shutil
import socket
import subprocess
from datetime import date

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, get_row, save_row
import features
from features import Feature, guard_blueprint, is_installed, register
from i18n import N_, gettext as _
from restore import WriteTask, register_apply
from modules import blockdev, lio, svc
from tasks import start_task, task_response

tgt_bp = Blueprint("tgt", __name__)

SERVICE = "tgt"
CONF_DIR = "/etc/tgt/conf.d"
TARGETS_CONF = "/etc/tgt/targets.conf"
CONF_PREFIX = "thothnas-"
PREFIX = "tgt_"
DEFAULTS = {"enabled": "0", "extra": "", "backend": "tgt"}
BACKENDS = ("auto", "lio", "tgt")
IQN_RE = re.compile(r"^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(:[a-z0-9._:-]+)?$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")
# An initiator's name, as LIO's ACLs take it (and tgt's initiator-name)
INITIATOR_RE = re.compile(r"^(iqn\.\d{4}-\d{2}\.[A-Za-z0-9.-]+(:\S+)?|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})$")
CHAP_USER_RE = re.compile(r"^[\x21-\x7e]{1,255}$")
CHAP_PASSWORD_RE = re.compile(r"^[\x21-\x7e]{12,255}$")
CHAP_FIELDS = ("chap_user", "chap_password", "mutual_user", "mutual_password")


def _service() -> str:
    return lio.SERVICE if backend() == "lio" else SERVICE


def _in_use() -> str:
    if svc.active(_service()) and _sessions():
        return _("initiators are connected; disconnect them or turn the targets off first")
    # Its targets live in the kernel: they'd stay there with rtslib gone
    if svc.active(lio.SERVICE):
        return _("turn off Serve iSCSI targets first")
    return ""


def _ready() -> bool:
    """Either backend is there: installs from before LIO have only tgt
    until the feature is updated."""
    return bool(shutil.which("tgtd")) or lio.rtslib_installed()


FEATURE = register(Feature(
    id="tgt", name=N_("iSCSI Targets"), section=N_("Sharing"), icon="fa fa-hard-drive",
    description=N_("Offer disks, volumes or image files to other machines as iSCSI block devices "
                   "(LIO, the kernel's own target, or tgt)."),
    packages=["tgt", "python3-rtslib-fb"],
    daemons=lambda: [_service()],
    install_recommends=False,
    off_after_install=SERVICE,
    post_uninstall="sharing/lio_cleanup.yml",
    in_use=_in_use,
    ready=_ready,
))
guard_blueprint(tgt_bp, "tgt")


def _settings():
    return svc.settings(PREFIX, DEFAULTS)


def lio_problem() -> str:
    """Why LIO can't serve the targets here, or ""."""
    if features.container():
        return _("LIO is part of the kernel, which belongs to the host in %(what)s", what=features.container_name())
    if not lio.kernel_has_lio():
        return _("this kernel has no LIO modules (iscsi_target_mod)")
    if not lio.rtslib_installed():
        return _("python3-rtslib-fb isn't installed; update iSCSI Targets on the Features page")
    return ""


def tgt_problem() -> str:
    return "" if shutil.which("tgtd") else _("tgt isn't installed; update iSCSI Targets on the Features page")


def backend(choice=None) -> str:
    """lio or tgt: the one chosen, or for auto tgt unless only LIO can run."""
    choice = choice or _settings()["backend"]
    if choice in ("lio", "tgt"):
        return choice
    return "lio" if tgt_problem() and not lio_problem() else "tgt"


def _lio_refusals(targets, extra) -> list:
    """What LIO can't do of the targets and global options: tgt's own lines,
    initiators allowed by address, and names rtslib doesn't take."""
    out = [_("the global options (tgt's own targets.conf lines)")] if extra.strip() else []
    for t in targets:
        if (t.get("extra") or "").strip():
            out.append(_("the extra options of target %(name)s", name=t["name"]))
        if not lio.name_ok(t["iqn"]):
            out.append(_("the IQN %(iqn)s (LIO wants two dots after the date, like "
                         "iqn.2026-01.lan.nas:games)", iqn=t["iqn"]))
        names = (t.get("initiators") or "").split()
        addrs = [i for i in names if not INITIATOR_RE.match(i)]
        if addrs:
            out.append(_("target %(name)s allows %(addresses)s by address", name=t["name"], addresses=", ".join(addrs)))
        odd = [i for i in names if INITIATOR_RE.match(i) and not lio.name_ok(i)]
        if odd:
            out.append(_("the initiator names %(names)s (LIO wants two dots after the date)", names=", ".join(odd)))
    return out


def migrate():
    """At start: CHAP logins written as tgt lines in the extra options
    become fields."""
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM tgt_targets").fetchall()
        for t in rows:
            if t["chap_user"] or not t["extra"]:
                continue
            found, keep = {}, []
            for line in t["extra"].splitlines():
                m = re.match(r"^\s*(incominguser|outgoinguser)\s+(\S+)\s+(\S+)\s*$", line)
                if m and m.group(1) not in found:
                    found[m.group(1)] = (m.group(2), m.group(3))
                else:
                    keep.append(line)
            if "incominguser" not in found:
                continue
            user, password = found["incominguser"]
            mutual = found.get("outgoinguser", ("", ""))
            conn.execute("UPDATE tgt_targets SET chap_user = ?, chap_password = ?, mutual_user = ?, mutual_password = ?, "
                         "extra = ? WHERE id = ?", (user, password, mutual[0], mutual[1], "\n".join(keep).strip(), t["id"]))


def _targets():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM tgt_targets ORDER BY name")]


def _images():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM tgt_images ORDER BY path")]


def _sessions() -> dict:
    """{iqn: [initiators]}: addresses from tgtadm; from LIO an address where
    the kernel says, else the initiator's name."""
    if backend() == "lio":
        out = {}
        for s in lio.sessions():
            out.setdefault(s["iqn"], []).append(s["address"] or s["initiator"])
        return out
    r = subprocess.run(["tgtadm", "--lld", "iscsi", "--mode", "target", "--op", "show"], capture_output=True, text=True)
    out, current = {}, None
    for line in r.stdout.splitlines():
        m = re.match(r"^Target \d+: (\S+)", line)
        if m:
            current = m.group(1)
            out[current] = []
            continue
        m = re.match(r"^\s+IP Address: (\S+)", line)
        if m and current:
            out[current].append(m.group(1))
    return {k: v for k, v in out.items() if v}


def _lio_busy(iqns=None) -> str:
    """Under a running LIO, the refusal for a change that would take down
    targets (iqns; None for all) with computers connected, or "". Making a
    target again under an initiator that had reconnected after an earlier
    change crashed Debian 13's kernel (6.12) every time; 7.2 was fine."""
    if backend() != "lio" or not svc.active(lio.SERVICE):
        return ""
    busy = {i: s for i, s in _sessions().items() if s and (iqns is None or i in iqns)}
    if not busy:
        return ""
    who = "; ".join(f"{', '.join(s)} ({i})" for i, s in sorted(busy.items()))
    return _("With LIO, a target is changed only while no computer is connected to it: changing one under "
             "a connected computer has crashed the system in testing. Disconnect %(who)s first, then try again.",
             who=who)


def _lio_changes(old, new) -> bool:
    """Whether LIO would take the target down to go from row old to new."""
    def built(t):
        if not t:
            return {}
        cfg = lio.build_config([t])
        return {"targets": cfg["targets"], "storage_objects": cfg["storage_objects"]}
    return built(old) != built(new)


def _target_conf(t) -> str:
    lines = [f"# Generated by ThothNAS - do not edit, changes will be overwritten", f"<target {t['iqn'].lower()}>"]
    lines += [f"    backing-store {b.strip()}" for b in t["backing"].split(",") if b.strip()]
    for i in (t["initiators"] or "").split():
        try:
            ipaddress.ip_network(i, strict=False)
            lines.append(f"    initiator-address {i}")
        except ValueError:
            lines.append(f"    initiator-name {i}")
    if t.get("chap_user"):
        lines.append(f"    incominguser {t['chap_user']} {t['chap_password']}")
        if t.get("mutual_user"):
            lines.append(f"    outgoinguser {t['mutual_user']} {t['mutual_password']}")
    lines += [f"    {l.strip()}" for l in (t["extra"] or "").splitlines() if l.strip()]
    lines.append("</target>")
    return "\n".join(lines) + "\n"


def _stable_backing(write=None):
    """Targets saved with kernel names (/dev/sdb) get the disk's by-id name,
    while the kernel name is still the disk they were made with."""
    with get_db() as conn:
        for t in conn.execute("SELECT id, name, backing FROM tgt_targets").fetchall():
            stable = ",".join(blockdev.stable_path(b) for b in t["backing"].split(","))
            if stable != t["backing"]:
                conn.execute("UPDATE tgt_targets SET backing = ? WHERE id = ?", (stable, t["id"]))
                if write:
                    write(f"Target {t['name']} now uses {stable} (was {t['backing']}).\n")


def _conf_iqn(text) -> str:
    m = re.search(r"^<target (\S+)>", text, re.M)
    return m.group(1) if m else ""


def _same_device_conf(text) -> str:
    """A target's file with each disk by the device it names, so a disk
    renamed to its by-id link doesn't count as a change."""
    return re.sub(r"^(\s*backing-store )(\S+)$", lambda m: m.group(1) + os.path.realpath(m.group(2)), text, flags=re.M)


def _disconnect(iqn, update, write):
    """Drop a target's initiators so tgt-admin can take it away (update off)
    or make it again from its file (update on), which it skips for a target
    in use. tgt closes the connections; open-iscsi clients log back in."""
    args = ["--update", iqn, "-c", TARGETS_CONF] if update else ["--delete", iqn]
    r = subprocess.run(["tgt-admin", *args, "--force"], capture_output=True, text=True)
    write(r.stdout + r.stderr)
    return r.returncode


def apply(task) -> int:
    """Serve the targets with the backend chosen, the other one off first
    (both want port 3260)."""
    s = _settings()
    _stable_backing(task.write)
    enabled = s["enabled"] == "1"
    if backend() == "lio":
        problem = lio_problem() if enabled else ""
        if problem:
            task.write(f"LIO can't be used: {problem}\n")
            return 1
        rc = _apply_tgt(task, False) if svc.active(SERVICE) else 0
        sessions = _sessions() if enabled and svc.active(lio.SERVICE) else {}
        return lio.apply(_targets(), enabled, sessions, task.write) or rc
    rc = lio.apply([], False, {}, task.write)
    problem = tgt_problem() if enabled else ""
    if problem:
        task.write(f"tgt can't be used: {problem}\n")
        return 1
    return _apply_tgt(task, enabled) or rc


def _apply_tgt(task, enabled) -> int:
    s = _settings()
    os.makedirs(CONF_DIR, exist_ok=True)
    with open(TARGETS_CONF, "w") as f:
        f.write("# Generated by ThothNAS - do not edit, changes will be overwritten\n"
                + (s["extra"].strip() + "\n" if s["extra"].strip() else "") + f"include {CONF_DIR}/*.conf\n")
    old = {}
    for f in os.listdir(CONF_DIR):
        if f.startswith(CONF_PREFIX) and f.endswith(".conf"):
            with open(os.path.join(CONF_DIR, f)) as fh:
                old[f] = fh.read()
    new = {f"{CONF_PREFIX}{t['id']}.conf": _target_conf(t) for t in _targets() if t["enabled"]}
    for name, text in new.items():
        with open(os.path.join(CONF_DIR, name), "w") as f:
            f.write(text)
    for f in set(old) - set(new):
        os.remove(os.path.join(CONF_DIR, f))
    running = enabled and svc.active(SERVICE)
    sessions = _sessions() if running else {}
    live = {_conf_iqn(t) for t in new.values()}
    gone = {_conf_iqn(t) for t in old.values()} - live
    changed = {_conf_iqn(t) for f, t in new.items() if f in old and _same_device_conf(old[f]) != _same_device_conf(t)}
    for iqn in sorted(gone & set(sessions)):
        task.write(f"Disconnecting {', '.join(sessions[iqn])} from {iqn}, which was turned off or deleted.\n")
        _disconnect(iqn, False, task.write)
    # Reload (tgt-admin --update) keeps unchanged targets' sessions
    rc = svc.apply(SERVICE, enabled, task.write, "reload" if running else "restart")
    for iqn in sorted(changed & set(sessions)):
        task.write(f"Reconnecting {', '.join(sessions[iqn])} to {iqn} to apply its changes.\n")
        rc = _disconnect(iqn, True, task.write) or rc
    return rc


def _block_candidates() -> list:
    """Whole disks, LVM volumes and zvols with no filesystem, nothing mounted,
    not shared already (here or over NVMe)."""
    return blockdev.share_candidates()


def _exports() -> list:
    if not is_installed("tgt"):
        return []
    return [(_("target %(name)s", name=t["name"]), b) for t in _targets() for b in t["backing"].split(",") if b]


blockdev.register_exports(N_("iSCSI Targets"), "/tgt/", _exports)


# --- Routes ---

@tgt_bp.route("/")
@login_required
def index():
    return render_template("tgt/index.html")


@tgt_bp.route("/api/state")
@login_required
def state():
    images = _images()
    for im in images:
        im["size"] = os.path.getsize(im["path"]) if os.path.exists(im["path"]) else None
        im["used"] = os.path.exists(im["path"]) and os.stat(im["path"]).st_blocks * 512
    used = backend()
    active = svc.active(_service())
    sessions = _sessions() if active else {}
    targets = _targets()
    for t in targets:
        t["sessions"] = sessions.get(t["iqn"].lower(), [])
        # Shown and saved again by the name apply gives it
        t["backing"] = ",".join(blockdev.stable_path(b) for b in t["backing"].split(","))
        # Never sent back: left empty on saving, they stay as they are
        t["chap_password"] = t["mutual_password"] = ""
    return jsonify({"settings": _settings(), "targets": targets, "images": images, "active": active,
                    "backend": used, "lio_problem": lio_problem(), "tgt_problem": tgt_problem(),
                    "blocks": _block_candidates(),
                    "iqn_prefix": iqn_prefix()})


def iqn_prefix() -> str:
    """iqn.<year-month>.<the domain, reversed>.<host>. A host without a domain
    goes under thothnas.org: LIO needs two dots after the date."""
    host = socket.getfqdn().lower().split(".")
    authority = ".".join(reversed(host)) if len(host) > 1 else f"org.thothnas.{host[0]}"
    return f"iqn.{date.today():%Y-%m}.{authority}"


@tgt_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    d = request.get_json(silent=True) or {}
    extra = str(d.get("extra", "")).strip()
    choice = d.get("backend") or _settings()["backend"]
    if re.search(r"^\s*include\b", extra, re.M):
        return jsonify({"error": _("include is set by ThothNAS")}), 400
    if choice not in BACKENDS:
        return jsonify({"error": _("choose automatic, LIO or tgt")}), 400
    if choice == "lio" and lio_problem():
        return jsonify({"error": _("LIO can't be used here: %(why)s", why=lio_problem())}), 400
    if backend(choice) == "lio":
        refused = _lio_refusals(_targets(), extra)
        if refused:
            return jsonify({"error": _("LIO can't take %(what)s. LIO allows computers by their initiator name "
                                       "(iqn....) only; to limit them by address, use the Firewall page, or "
                                       "choose tgt.", what="; ".join(refused))}), 400
    # Turning the targets off, or another backend, ends every session
    if not svc.flag(d.get("enabled")) or backend(choice) != "lio":
        busy = _lio_busy()
        if busy:
            return jsonify({"error": busy}), 409
    svc.save_settings(PREFIX, {"enabled": svc.flag(d.get("enabled")), "extra": extra, "backend": choice})
    return task_response(start_task("iSCSI targets", apply))


def _target_values(d, target_id=None):
    v = {"name": str(d.get("name", "")).strip().lower(), "iqn": str(d.get("iqn", "")).strip().lower(),
         "backing": ",".join(b.strip() for b in str(d.get("backing", "")).split(",") if b.strip()),
         "initiators": " ".join(str(d.get("initiators", "")).split()), "extra": str(d.get("extra", "")).strip(),
         "enabled": 1 if d.get("enabled", True) else 0}
    if not NAME_RE.match(v["name"]):
        raise ValueError(_("name: lowercase letters, numbers, dot and dash"))
    if not IQN_RE.match(v["iqn"]):
        raise ValueError(_("the IQN looks like iqn.2026-01.com.example:name"))
    if not v["backing"]:
        raise ValueError(_("choose at least one image or device"))
    # Only what the page offers: a disk image made here or a free disk,
    # never the system disk or one in use (exported, its data would be
    # written from two places at once). What the target uses already
    # stays allowed: a client writes its own filesystem onto the disk.
    allowed = {im["path"] for im in _images()} | {b["device"] for b in _block_candidates()}
    if target_id:
        with get_db() as conn:
            row = conn.execute("SELECT backing FROM tgt_targets WHERE id = ?", (target_id,)).fetchone()
        allowed |= set(row["backing"].split(",")) if row else set()
    # By the device, whichever of its names the page sent
    allowed = {os.path.realpath(a) for a in allowed}
    for b in v["backing"].split(","):
        if os.path.realpath(b) not in allowed or not os.path.exists(b):
            raise ValueError(_("%(path)s isn't a disk image made here or a free disk", path=b))
    v["backing"] = ",".join(blockdev.stable_path(b) for b in v["backing"].split(","))
    if any(c in v["extra"] + v["initiators"] for c in "<>"):
        raise ValueError(_("extra options are lines inside the target, not blocks"))
    if backend() == "lio":
        refused = _lio_refusals([v], "")
        if refused:
            raise ValueError(_("LIO can't take %(what)s. LIO allows computers by their initiator name (iqn....) "
                               "only; to limit them by address, use the Firewall page, or choose tgt in Global "
                               "options.", what="; ".join(refused)))
    v.update(_chap_values(d, target_id))
    return v


def _chap_values(d, target_id) -> dict:
    """The CHAP login, and the target's own for mutual CHAP. A password left
    empty keeps the one saved (the page is never sent them)."""
    old = {}
    if target_id:
        with get_db() as conn:
            row = conn.execute("SELECT * FROM tgt_targets WHERE id = ?", (target_id,)).fetchone()
        old = dict(row) if row else {}
    v = {k: str(d.get(k) or "").strip() for k in CHAP_FIELDS}
    for user, password in (("chap_user", "chap_password"), ("mutual_user", "mutual_password")):
        if not v[user]:
            v[password] = ""
        elif not v[password] and old.get(user) and old.get(password):
            v[password] = old[password]
    if v["mutual_user"] and not v["chap_user"]:
        raise ValueError(_("mutual CHAP needs the initiator's CHAP login too"))
    for user, password in (("chap_user", "chap_password"), ("mutual_user", "mutual_password")):
        if v[user] and not CHAP_USER_RE.match(v[user]):
            raise ValueError(_("CHAP user names have no spaces"))
        if v[user] and not CHAP_PASSWORD_RE.match(v[password]):
            raise ValueError(_("CHAP passwords are at least 12 characters, without spaces"))
    if v["mutual_user"] and v["mutual_password"] == v["chap_password"]:
        raise ValueError(_("the mutual CHAP password must differ from the initiator's"))
    return v


@tgt_bp.route("/api/targets", methods=["POST"])
@tgt_bp.route("/api/targets/<int:target_id>", methods=["PUT"])
@login_required
def save_target(target_id=None):
    try:
        v = _target_values(request.get_json(silent=True) or {}, target_id)
        old = get_row("tgt_targets", target_id) if target_id else None
        if old and _lio_changes(old, {**old, **v}):
            busy = _lio_busy({old["iqn"].lower()})
            if busy:
                return jsonify({"error": busy}), 409
        if save_row("tgt_targets", target_id or None, v) is None:
            return jsonify({"error": _("it was deleted meanwhile; reload the page")}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        if "UNIQUE" in str(e):
            return jsonify({"error": _("that name or IQN is already used")}), 400
        raise
    return task_response(start_task("iSCSI targets", apply))


@tgt_bp.route("/api/targets/<int:target_id>", methods=["DELETE"])
@login_required
def delete_target(target_id):
    old = get_row("tgt_targets", target_id)
    busy = old and old["enabled"] and _lio_busy({old["iqn"].lower()})
    if busy:
        return jsonify({"error": busy}), 409
    with get_db() as conn:
        conn.execute("DELETE FROM tgt_targets WHERE id = ?", (target_id,))
    return task_response(start_task("iSCSI targets", apply))


@tgt_bp.route("/api/images", methods=["POST"])
@login_required
def create_image():
    d = request.get_json(silent=True) or {}
    path = str(d.get("path", "")).strip()
    try:
        size = int(d.get("size_gb"))
        if size < 1:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": _("the size is a whole number of GB")}), 400
    if not path.startswith("/") or not os.path.isdir(os.path.dirname(path)) or re.search(r"[\s,]", path):
        return jsonify({"error": _("choose a file path in an existing folder, without spaces or commas")}), 400
    if os.path.exists(path):
        return jsonify({"error": _("%(path)s already exists", path=path)}), 400
    # Sparse: takes space only as it's written
    r = subprocess.run(["truncate", "-s", f"{size}G", path], capture_output=True, text=True)
    if r.returncode:
        return jsonify({"error": r.stderr.strip()}), 500
    with get_db() as conn:
        conn.execute("INSERT INTO tgt_images (path) VALUES (?)", (path,))
    return jsonify({"ok": True})


@tgt_bp.route("/api/images/<int:image_id>/grow", methods=["POST"])
@login_required
def grow_image(image_id):
    try:
        add = int((request.get_json(silent=True) or {}).get("add_gb"))
        if add < 1:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": _("grow by a whole number of GB")}), 400
    with get_db() as conn:
        row = conn.execute("SELECT path FROM tgt_images WHERE id = ?", (image_id,)).fetchone()
    if not row or not os.path.exists(row["path"]):
        return jsonify({"error": _("no such image")}), 404
    users = {t["iqn"].lower() for t in _targets() if t["enabled"] and row["path"] in t["backing"].split(",")}
    busy = users and _lio_busy(users)
    if busy:
        return jsonify({"error": busy}), 409
    r = subprocess.run(["truncate", "-s", f"+{add}G", row["path"]], capture_output=True, text=True)
    if r.returncode:
        return jsonify({"error": r.stderr.strip()}), 500
    note = _("Rescan on the initiator and grow its partition/filesystem to use the space.")
    # LIO keeps an image's size from when its target was made: make it again
    if backend() == "lio" and any(row["path"] in t["backing"].split(",") for t in _targets() if t["enabled"]):
        return jsonify({"ok": True, "task": start_task("iSCSI targets", apply), "note": note})
    return jsonify({"ok": True, "note": note})


@tgt_bp.route("/api/images/<int:image_id>", methods=["DELETE"])
@login_required
def delete_image(image_id):
    with get_db() as conn:
        row = conn.execute("SELECT path FROM tgt_images WHERE id = ?", (image_id,)).fetchone()
        if not row:
            return jsonify({"error": _("no such image")}), 404
        users = [t["name"] for t in conn.execute("SELECT name, backing FROM tgt_targets")
                 if row["path"] in t["backing"].split(",")]
        if users:
            return jsonify({"error": _("used by target %(names)s", names=', '.join(users))}), 409
        conn.execute("DELETE FROM tgt_images WHERE id = ?", (image_id,))
    if (request.args.get("file") or "") == "1" and os.path.exists(row["path"]):
        os.remove(row["path"])
    return jsonify({"ok": True})

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    return apply(WriteTask(write))


register_apply("tgt", restore_apply, "sharing", feature='tgt')

# Folders this section uses (svc.path_users)
svc.register_paths("iSCSI Targets", "/tgt/", svc.paths_query("SELECT 'target ' || name, backing FROM tgt_targets", split=","))
svc.register_paths("iSCSI Targets", "/tgt/", svc.paths_query("SELECT 'disk image', path FROM tgt_images"))
