#!/usr/bin/env python3
"""Encryption: LUKS containers on whole disks or partitions.

Containers are found with blkid; /etc/crypttab holds auto-unlock, either
with a random key file in /etc/luks-keys/<uuid> or with Clevis (a Tang
server and/or the TPM2) answering systemd's password prompt at boot.

Unlocking opens the container as <device>-crypt, activates an LVM volume
group inside it, and mounts whatever /etc/fstab has for the filesystems in
it. Locking unmounts and deactivates them first.

Passphrases go to cryptsetup and clevis on stdin, never on a command line;
uploaded key files are kept in KEY_TMP (on /run) only while in use.
"""

import io
import json
import os
import re
import secrets
import subprocess
import tempfile

from flask import Blueprint, jsonify, render_template, request, send_file

from auth import login_required
from features import FEATURES, Feature, guard_blueprint, is_installed, register, update_in_task
from i18n import N_, gettext as _
from tasks import run_command, start_task, task_response

luks_bp = Blueprint("luks", __name__)

CRYPTTAB = "/etc/crypttab"
KEY_DIR = "/etc/luks-keys"
KEY_TMP = "/run/thothnas-keys"
CIPHERS = ("aes-xts-plain64", "serpent-xts-plain64", "twofish-xts-plain64")
LABEL_RE = re.compile(r"^[A-Za-z0-9_.-]{0,47}$")
UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
UNLOCK_METHODS = ("keyfile", "tang", "tpm2", "tangtpm2")


def _run(*cmd, stdin=None, timeout=120):
    try:
        r = subprocess.run(list(cmd), input=stdin, capture_output=True, text=stdin is None or isinstance(stdin, str),
                           timeout=timeout, env={**os.environ, "LC_ALL": "C"})
        out = r.stdout if isinstance(r.stdout, str) else r.stdout.decode(errors="replace")
        err = r.stderr if isinstance(r.stderr, str) else r.stderr.decode(errors="replace")
        return r.returncode, out, err
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)


def _containers_all() -> list:
    rc, out, _x = _run("blkid", "-t", "TYPE=crypto_LUKS", "-o", "device")
    return [d for d in out.split() if d.startswith("/dev/")] if rc == 0 else []


def _crypttab() -> list:
    """Lines of /etc/crypttab: entries as dicts, other lines as strings."""
    try:
        with open(CRYPTTAB) as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        t = line.strip()
        if not t or t.startswith("#"):
            out.append(line)
            continue
        p = t.split(None, 3)
        out.append({"name": p[0], "device": p[1] if len(p) > 1 else "none",
                    "keyfile": p[2] if len(p) > 2 else "none", "options": p[3] if len(p) > 3 else "luks"})
    return out


def _write_crypttab(lines):
    text = "\n".join(l if isinstance(l, str) else "\t".join((l["name"], l["device"], l["keyfile"], l["options"]))
                     for l in lines) + "\n"
    tmp = CRYPTTAB + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, CRYPTTAB)


def _crypttab_entry(uuid):
    return next((l for l in _crypttab() if isinstance(l, dict) and l["device"] == f"UUID={uuid}"), None)


def _luks_in_use() -> str:
    open_ = [c["device"] for c in map(_container, _containers_all()) if c and c["unlocked"]]
    if open_:
        return _("encrypted devices are unlocked (%(devices)s); lock them first", devices=', '.join(open_))
    if any(isinstance(l, dict) for l in _crypttab()):
        return "/etc/crypttab unlocks devices at boot; turn auto-unlock off first"
    return ""


FEATURE = register(Feature(
    id="luks", name=N_("Encryption"), section=N_("Storage"), icon="fa fa-lock",
    host_only=N_("the disks themselves, which belong to the host"),
    description=N_("LUKS encrypted disks: create, unlock and lock them, manage keys, unlock at boot."),
    # systemd-cryptsetup unlocks /etc/crypttab entries at boot; Recommends
    # would add initramfs support, only needed for an encrypted root
    packages=["cryptsetup", "systemd-cryptsetup"],
    install_recommends=False,
    in_use=_luks_in_use,
))
guard_blueprint(luks_bp, "luks")

# Installed the first time a container is set to unlock with Clevis
CLEVIS = register(Feature(
    id="clevis", name="Clevis", section=N_("Storage"), icon="fa fa-key",
    host_only=N_("the disks themselves, which belong to the host"),
    lives_on=N_("Encryption › Unlock at boot"),
    description=N_("Unlocks encrypted disks at boot with a Tang server or the TPM2 instead of a stored key."),
    packages=["clevis", "clevis-luks", "clevis-systemd", "clevis-tpm2"],
    install_recommends=False,
    services=["clevis-luks-askpass.path"],
))


# --- Containers ---

def _mapper_name(device):
    return os.path.basename(device) + "-crypt" if not device.startswith("/dev/mapper/") \
        else device.removeprefix("/dev/mapper/") + "-crypt"


def _dump(device) -> str:
    rc, out, _x = _run("cryptsetup", "luksDump", device)
    return out if rc == 0 else ""


def _used_slots(dump) -> list:
    # LUKS2: "  0: luks2" under Keyslots; LUKS1: "Key Slot 0: ENABLED"
    slots = re.findall(r"^Key Slot (\d+): ENABLED", dump, re.M)
    if not slots:
        m = re.search(r"^Keyslots:\n((?:[ \t].*\n?)*)", dump, re.M)
        slots = re.findall(r"^\s{2}(\d+): ", m.group(1), re.M) if m else []
    return [int(s) for s in slots]


def _clevis_slots(device) -> list:
    if not is_installed("clevis"):
        return []
    rc, out, _x = _run("clevis", "luks", "list", "-d", device)
    return [int(m) for m in re.findall(r"^(\d+):", out, re.M)] if rc == 0 else []


def _holder(device):
    """The open dm device on top of the container, if any."""
    name = os.path.basename(os.path.realpath(device))
    for h in os.listdir(f"/sys/class/block/{name}/holders") if os.path.isdir(f"/sys/class/block/{name}/holders") else []:
        try:
            with open(f"/sys/class/block/{h}/dm/uuid") as f:
                if f.read().startswith("CRYPT-"):
                    with open(f"/sys/class/block/{h}/dm/name") as n:
                        return "/dev/mapper/" + n.read().strip()
        except OSError:
            continue
    return None


def _container(device):
    dump = _dump(device)
    if not dump:
        return None
    uuid = (re.search(r"^UUID:\s*(\S+)", dump, re.M) or [None, ""])[1]
    version = (re.search(r"^Version:\s*(\d+)", dump, re.M) or [None, ""])[1]
    label = (re.search(r"^Label:\s*(.*)$", dump, re.M) or [None, ""])[1].strip()
    if label == "(no label)":
        label = ""
    rc, out, _x = _run("lsblk", "-dnbo", "SIZE", device)
    entry = _crypttab_entry(uuid)
    decrypted = _holder(device)
    return {
        "device": device, "uuid": uuid, "version": version, "label": label,
        "size": int(out.strip() or 0) if rc == 0 else 0,
        "unlocked": bool(decrypted), "decrypted": decrypted,
        "slots": _used_slots(dump),
        "autounlock": bool(entry),
        "autounlock_method": "" if not entry else ("clevis" if entry["keyfile"] in ("none", "-") else "keyfile"),
    }


def _get_container(device):
    if device not in _containers_all():
        return None
    return _container(device)


# --- Keys from the request ---

class Key:
    """A passphrase or uploaded key file from a form, as cryptsetup arguments."""

    def __init__(self, prefix=""):
        self.path = None
        f = request.files.get(prefix + "keyfile")
        if f and f.filename:
            os.makedirs(KEY_TMP, mode=0o700, exist_ok=True)
            fd, self.path = tempfile.mkstemp(dir=KEY_TMP)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as out:
                f.save(out)
            if os.path.getsize(self.path) == 0:
                self.close()
                raise ValueError(_("the key file is empty"))
            self.passphrase = None
        else:
            self.passphrase = request.form.get(prefix + "passphrase", "")
            if not self.passphrase:
                raise ValueError(_("enter a passphrase or choose a key file"))

    def args(self, flag="--key-file"):
        """Arguments and stdin for cryptsetup."""
        return ([flag, self.path], None) if self.path else ([f"{flag}=-"], self.passphrase)

    def close(self):
        if self.path:
            try:
                os.remove(self.path)
            except OSError:
                pass
            self.path = None


def _with_keys(*prefixes):
    """Parse keys from the form; returns (keys, error response)."""
    keys = []
    try:
        for p in prefixes:
            keys.append(Key(p))
    except ValueError as e:
        for k in keys:
            k.close()
        return None, (jsonify({"error": str(e)}), 400)
    return keys, None


def _test_key(device, key) -> bool:
    args, stdin = key.args()
    rc, _x,_x_ = _run("cryptsetup", "open", "--test-passphrase", device, *args, stdin=stdin)
    return rc == 0


def _container_or_404(device):
    c = _get_container(device)
    if not c:
        return None, (jsonify({"error": _("no LUKS container on %(device)s", device=device)}), 404)
    return c, None


def _err(msg, code=400):
    return jsonify({"error": msg}), code


# --- Mounting what's inside ---

def _inner_devices(decrypted) -> list:
    """The decrypted device, or the logical volumes when it is an LVM PV."""
    rc, out, _x = _run("pvs", "--noheadings", "-o", "vg_name", decrypted)
    vg = out.strip() if rc == 0 else ""
    if not vg:
        return [decrypted]
    _run("vgchange", "-a", "y", vg)
    _run("udevadm", "settle", "--timeout=30")
    rc, out, _x = _run("lvs", "--noheadings", "-o", "lv_path", vg)
    return [l.strip() for l in out.splitlines() if l.strip()]


def _mount_inside(task, decrypted):
    for dev in _inner_devices(decrypted):
        rc, out, _x = _run("blkid", "-o", "value", "-s", "UUID", dev)
        uuid = out.strip()
        rc, fstype, _x = _run("blkid", "-o", "value", "-s", "TYPE", dev)
        fstype = fstype.strip()
        if not uuid:
            continue
        targets = set()
        for src in (f"UUID={uuid}", dev):
            rc, out, _x = _run("findmnt", "--fstab", "-n", "-o", "TARGET", "-S", src)
            targets.update(out.split())
        if not targets:
            task.write(f"{dev}: no /etc/fstab entry; add one on the Filesystems page to mount it on unlock\n")
            continue
        if fstype == "btrfs":
            # A multi-device btrfs waits until all its devices are unlocked
            rc, out, _x = _run("btrfs", "filesystem", "show", uuid)
            if "missing" in out.lower():
                task.write(f"{dev}: btrfs devices still missing; mount after unlocking the rest\n")
                continue
        for target in sorted(targets):
            if subprocess.run(["mountpoint", "-q", target]).returncode == 0:
                task.write(f"{target} is already mounted\n")
                continue
            run_command(task, ["mount", target])


# --- Routes ---

@luks_bp.route("/")
@login_required
def index():
    return render_template("luks/index.html", ciphers=CIPHERS)


@luks_bp.route("/api/containers")
@login_required
def list_containers():
    containers = [c for c in map(_container, _containers_all()) if c]
    live = {c["uuid"] for c in containers}
    # Auto-unlock entries for containers that are gone
    for l in _crypttab():
        if isinstance(l, dict) and l["device"].startswith("UUID=") and l["device"][5:] not in live:
            containers.append({"device": l["name"], "uuid": l["device"][5:], "stale": True, "autounlock": True,
                               "autounlock_method": "clevis" if l["keyfile"] in ("none", "-") else "keyfile"})
    return jsonify({"containers": containers, "tpm2": os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0"),
                    "clevis": is_installed("clevis")})


@luks_bp.route("/api/candidates")
@login_required
def candidates():
    """Disks and partitions with nothing on them that could hold a container."""
    rc, out, _x = _run("lsblk", "-J", "-b", "-o", "PATH,TYPE,SIZE,MODEL,FSTYPE,MOUNTPOINT,RO,PKNAME")
    try:
        devs = json.loads(out).get("blockdevices", [])
    except ValueError:
        return jsonify([])
    result = []
    from modules import blockdev
    shared = blockdev.exported()

    def walk(dev, parent_busy=False):
        children = dev.get("children") or []
        busy = bool(dev.get("fstype") or dev.get("mountpoint")) or any(c.get("type") == "crypt" for c in children)
        name = os.path.basename(os.path.realpath(dev["path"]))
        holders = os.listdir(f"/sys/class/block/{name}/holders") if os.path.isdir(f"/sys/class/block/{name}/holders") else []
        usable = (dev.get("type") in ("disk", "part", "raid1", "raid5", "raid6", "raid10", "lvm")
                  and not busy and not holders and not children and not str(dev.get("ro")) in ("1", "True", "true")
                  and not name.startswith(("zram", "loop", "zd", "sr")) and name not in shared)
        if usable:
            desc = f"{dev['path']} · {int(dev.get('size') or 0) / 1e9:.1f} GB"
            if dev.get("model"):
                desc += f" · {dev['model'].strip()}"
            result.append({"device": dev["path"], "description": desc})
        for c in children:
            walk(c)
    for d in devs:
        walk(d)
    return jsonify(sorted(result, key=lambda r: r["device"]))


@luks_bp.route("/api/details")
@login_required
def details():
    device = request.args.get("device", "")
    c, err = _container_or_404(device)
    return err or jsonify({"dump": _dump(device)})


@luks_bp.route("/api/create", methods=["POST"])
@login_required
def create():
    f = request.form
    device, label, cipher = f.get("device", ""), f.get("label", "").strip(), f.get("cipher", CIPHERS[0])
    allowed = {c["device"] for c in candidates().get_json()}
    if device not in allowed:
        return _err(_("that device is in use or not available"))
    if cipher not in CIPHERS:
        return _err(_("unknown cipher"))
    if not LABEL_RE.match(label):
        return _err(_("label: up to 47 letters, numbers, dot, dash and underscore"))
    keys, err = _with_keys("")
    if err:
        return err
    key = keys[0]
    rc, out, _x = _run("lsblk", "-dno", "TYPE", device)
    whole_disk = out.strip() == "disk"

    def job(task):
        try:
            # A partition table or old signatures must not survive under the container
            rc = run_command(task, ["sgdisk", "--zap-all", device] if whole_disk else ["wipefs", "-a", device])
            if rc:
                return rc
            run_command(task, ["partprobe", device])
            args, stdin = key.args()
            cmd = ["cryptsetup", "luksFormat", "--type", "luks2", "-q", "--cipher", cipher,
                   *(["--label", label] if label else []), device, *args]
            task.write(f"$ {' '.join(cmd)}\n")
            rc, out, err = _run(*cmd, stdin=stdin, timeout=600)
            task.write(out + err)
            if rc == 0:
                task.write(f"Created a LUKS container on {device}. Unlock it, then create a filesystem on "
                           f"/dev/mapper/{_mapper_name(device)} on the Filesystems page.\n")
            return rc
        finally:
            key.close()
    return task_response(start_task(f"Encrypt {device}", job))


@luks_bp.route("/api/unlock", methods=["POST"])
@login_required
def unlock():
    device = request.form.get("device", "")
    c, err = _container_or_404(device)
    if err:
        return err
    keys, err = _with_keys("")
    if err:
        return err
    key = keys[0]
    discard = request.form.get("discards") in ("1", "true", "on")

    def job(task):
        try:
            if c["unlocked"]:
                task.write(f"{device} is already unlocked as {c['decrypted']}\n")
                decrypted = c["decrypted"]
            else:
                args, stdin = key.args()
                cmd = ["cryptsetup", "open", "--type", "luks", *(["--allow-discards"] if discard else []),
                       device, _mapper_name(device), *args]
                task.write(f"$ {' '.join(cmd)}\n")
                rc, out, err = _run(*cmd, stdin=stdin)
                task.write(out + err)
                if rc:
                    task.write("Wrong passphrase or key file?\n" if rc == 2 else "")
                    return rc
                _run("udevadm", "settle", "--timeout=30")
                decrypted = f"/dev/mapper/{_mapper_name(device)}"
                task.write(f"Unlocked as {decrypted}\n")
            _mount_inside(task, decrypted)
            return 0
        finally:
            key.close()
    return task_response(start_task(f"Unlock {device}", job))


@luks_bp.route("/api/lock", methods=["POST"])
@login_required
def lock():
    device = (request.get_json(silent=True) or {}).get("device", "")
    c, err = _container_or_404(device)
    if err:
        return err
    if not c["unlocked"]:
        return jsonify({"ok": True})

    def job(task):
        decrypted = c["decrypted"]
        # Unmount everything on it, deepest first
        rc, out, _x = _run("lsblk", "-lnpo", "NAME,MOUNTPOINT", decrypted)
        mounts = [l.split(None, 1)[1] for l in out.splitlines() if len(l.split(None, 1)) == 2]
        for target in sorted(mounts, key=len, reverse=True):
            if run_command(task, ["umount", target]):
                task.write(f"{target} is busy; close whatever is using it and try again\n")
                return 1
        rc, out, _x = _run("pvs", "--noheadings", "-o", "vg_name", decrypted)
        if out.strip():
            if run_command(task, ["vgchange", "-a", "n", out.strip()]):
                return 1
        return run_command(task, ["cryptsetup", "close", os.path.basename(decrypted)])
    return task_response(start_task(f"Lock {device}", job))


@luks_bp.route("/api/delete", methods=["POST"])
@login_required
def delete():
    device = (request.get_json(silent=True) or {}).get("device", "")
    c, err = _container_or_404(device)
    if err:
        return err
    if c["unlocked"]:
        return _err(_("lock it first"), 409)
    if c["autounlock"]:
        return _err(_("turn auto-unlock off first"), 409)
    dump = _dump(device)
    m = re.search(r"^Payload offset:\s*(\d+)", dump, re.M)
    if m:
        sectors = int(m.group(1))
    else:
        m = re.search(r"^\s+offset:\s*(\d+) \[bytes\]", dump, re.M)
        sectors = int(m.group(1)) // 512 if m else 32768
    rc, out, _x = _run("lsblk", "-dno", "TYPE", device)
    whole_disk = out.strip() == "disk"

    def job(task):
        # Key slots first, so the master key is gone even if wiping stops halfway
        rc = run_command(task, ["cryptsetup", "erase", "-q", device])
        if rc:
            return rc
        run_command(task, ["sgdisk", "--zap-all", device] if whole_disk else ["wipefs", "-a", device])
        return run_command(task, ["dd", "if=/dev/urandom", f"of={device}", "bs=512", f"count={sectors}",
                                  "conv=fsync", "status=none"])
    return task_response(start_task(f"Delete container on {device}", job))


# --- Keys ---

@luks_bp.route("/api/keys/<action>", methods=["POST"])
@login_required
def key_action(action):
    device = request.form.get("device", "")
    c, err = _container_or_404(device)
    if err:
        return err
    if action == "test":
        keys, err = _with_keys("")
        if err:
            return err
        try:
            ok = _test_key(device, keys[0])
        finally:
            keys[0].close()
        return jsonify({"ok": ok, "message": _("The key unlocks this container") if ok else _("The key does not unlock this container")})
    if action in ("add", "change"):
        keys, err = _with_keys("old_", "new_")
        if err:
            return err
        old, new = keys
        try:
            if not _test_key(device, old):
                return _err(_("the current key does not unlock this container"))
            # The current key on stdin (or its file); the new one always from a
            # file, a temporary one on /run for a passphrase
            old_args, old_stdin = old.args()
            verb = "luksAddKey" if action == "add" else "luksChangeKey"
            run = lambda target: _run("cryptsetup", verb, "-q", device, target, *old_args, stdin=old_stdin)
            rc, out, e = run(new.path) if new.path else _with_tmp(new.passphrase, run)
        finally:
            old.close()
            new.close()
        if rc:
            return _err((e or out).strip() or f"cryptsetup failed ({rc})", 500)
        return jsonify({"ok": True})
    if action == "remove":
        keys, err = _with_keys("")
        if err:
            return err
        key = keys[0]
        try:
            if len(c["slots"]) <= 1:
                return _err(_("that is the last key; the container could never be unlocked again"), 409)
            if not _test_key(device, key):
                return _err(_("that key does not unlock this container"))
            args, stdin = key.args()
            rc, out, e = _run("cryptsetup", "luksRemoveKey", "-q", device, *args, stdin=stdin)
        finally:
            key.close()
        return _err((e or out).strip(), 500) if rc else jsonify({"ok": True})
    if action == "kill":
        try:
            slot = int(request.form.get("slot", ""))
        except ValueError:
            return _err(_("choose a key slot"))
        if slot not in c["slots"]:
            return _err(_("that slot is not in use"))
        if len(c["slots"]) <= 1:
            return _err(_("that is the last key; the container could never be unlocked again"), 409)
        rc, out, e = _run("cryptsetup", "-q", "luksKillSlot", device, str(slot))
        return _err((e or out).strip(), 500) if rc else jsonify({"ok": True})
    return _err(_("unknown action"))


def _with_tmp(secret, fn):
    """Run fn(path) with the secret in a temporary 0600 file on /run."""
    os.makedirs(KEY_TMP, mode=0o700, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=KEY_TMP)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(secret)
        return fn(path)
    finally:
        os.remove(path)


# --- Header backup ---

@luks_bp.route("/api/header")
@login_required
def header_backup():
    device = request.args.get("device", "")
    c, err = _container_or_404(device)
    if err:
        return err
    os.makedirs(KEY_TMP, mode=0o700, exist_ok=True)
    path = os.path.join(KEY_TMP, f"header-{secrets.token_hex(8)}")
    rc, out, e = _run("cryptsetup", "luksHeaderBackup", device, "--header-backup-file", path)
    if rc:
        return _err((e or out).strip(), 500)
    with open(path, "rb") as f:
        data = f.read()
    os.remove(path)
    name = f"luks-header-{c['label'] or os.path.basename(device)}-{c['uuid'][:8]}.img"
    return send_file(io.BytesIO(data), as_attachment=True, download_name=name,
                     mimetype="application/octet-stream")


@luks_bp.route("/api/header", methods=["POST"])
@login_required
def header_restore():
    device = request.form.get("device", "")
    force = request.form.get("force") in ("1", "true", "on")
    f = request.files.get("header")
    if not f or not f.filename:
        return _err(_("choose a header backup file"))
    if device not in _containers_all() and _run("lsblk", "-dno", "TYPE", device)[0] != 0:
        return _err(_("no such device"))
    c = _get_container(device)
    if c and c["unlocked"]:
        return _err(_("lock it first"), 409)
    os.makedirs(KEY_TMP, mode=0o700, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=KEY_TMP)
    try:
        with os.fdopen(fd, "wb") as out:
            f.save(out)
        if _run("cryptsetup", "isLuks", path)[0] != 0:
            return _err(_("%(name)s is not a LUKS header backup", name=f.filename))
        backup_uuid = _run("cryptsetup", "luksUUID", path)[1].strip()
        device_uuid = c["uuid"] if c else ""
        if not force and backup_uuid != device_uuid:
            return _err(_("the backup is for container %(backup)s, but %(device)s is %(uuid)s; tick Force to write it anyway",
                          backup=backup_uuid, device=device, uuid=device_uuid) if device_uuid else
                        _("the backup is for container %(backup)s, but %(device)s is not readable; tick Force to write it anyway",
                          backup=backup_uuid, device=device), 409)
        rc, out, e = _run("cryptsetup", "luksHeaderRestore", "-q", device, "--header-backup-file", path)
    finally:
        os.remove(path)
    return _err((e or out).strip(), 500) if rc else jsonify({"ok": True})


# --- Auto-unlock ---

@luks_bp.route("/api/autounlock", methods=["POST"])
@login_required
def enable_autounlock():
    f = request.form
    device, method = f.get("device", ""), f.get("method", "keyfile")
    c, err = _container_or_404(device)
    if err:
        return err
    if c["autounlock"]:
        return _err(_("auto-unlock is already on"))
    if method not in UNLOCK_METHODS:
        return _err(_("unknown method"))
    tang_url, tang_thp = f.get("tang_url", "").strip(), f.get("tang_thp", "").strip()
    if "tang" in method and not re.match(r"^https?://[^\s]+$", tang_url):
        return _err(_("enter the Tang server URL, e.g. http://tang.example:7500"))
    if "tpm2" in method and not (os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")):
        return _err(_("this system has no TPM2"))
    keys, err = _with_keys("")
    if err:
        return err
    key = keys[0]
    if not _test_key(device, key):
        key.close()
        return _err(_("that key does not unlock this container"))
    discard = f.get("discards") in ("1", "true", "on")

    def job(task):
        try:
            options = ["luks", "nofail"]
            if method == "keyfile":
                os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
                keyfile = os.path.join(KEY_DIR, c["uuid"])
                with open(keyfile, "wb") as out:
                    out.write(secrets.token_bytes(512))
                os.chmod(keyfile, 0o400)
                args, stdin = key.args()
                rc, out, e = _run("cryptsetup", "luksAddKey", "-q", device, keyfile, *args, stdin=stdin)
                if rc:
                    os.remove(keyfile)
                    task.write(e or out)
                    return rc
                task.write(f"Added a key stored in {keyfile}\n")
            else:
                if not is_installed("clevis"):
                    rc = update_in_task(CLEVIS, task, "Installing Clevis first")
                    if rc:
                        return rc
                pins = {}
                if "tang" in method:
                    pins["tang"] = {"url": tang_url, **({"thp": tang_thp} if tang_thp else {})}
                if "tpm2" in method:
                    pins["tpm2"] = {}
                pin, config = (next(iter(pins.items())) if len(pins) == 1
                               else ("sss", {"t": 2, "pins": pins}))
                cmd = ["clevis", "luks", "bind", "-y", "-d", device, *(["-k", key.path] if key.path else ["-k", "-"]),
                       pin, json.dumps(config)]
                task.write(f"$ clevis luks bind -d {device} {pin} {json.dumps(config)}\n")
                rc, out, e = _run(*cmd, stdin=key.passphrase if not key.path else None)
                task.write(out + e)
                if rc:
                    return rc
                keyfile = "none"
                # Tang is reached over the network, so unlock once it's up
                if "tang" in method:
                    options.append("_netdev")
                    subprocess.run(["systemctl", "enable", "remote-cryptsetup.target"], capture_output=True)
            if discard:
                options.append("discard")
            lines = _crypttab()
            lines.append({"name": f"luks-{c['uuid']}", "device": f"UUID={c['uuid']}", "keyfile": keyfile,
                          "options": ",".join(options)})
            _write_crypttab(lines)
            task.write(f"Added to {CRYPTTAB}: unlocks at boot.\n")
            return 0
        finally:
            key.close()
    return task_response(start_task(f"Auto-unlock {device}", job))


@luks_bp.route("/api/autounlock/disable", methods=["POST"])
@login_required
def disable_autounlock():
    d = request.get_json(silent=True) or {}
    uuid = d.get("uuid", "")
    if not UUID_RE.match(uuid):
        return _err(_("bad UUID"))
    entry = _crypttab_entry(uuid)
    if not entry:
        return _err(_("auto-unlock is not on for that container"))
    device = next((dev for dev in _containers_all() if (_container(dev) or {}).get("uuid") == uuid), None)
    keyfile = os.path.join(KEY_DIR, uuid)
    if device:
        c = _container(device)
        if entry["keyfile"] in ("none", "-"):
            slots = _clevis_slots(device)
            if len(c["slots"]) - len(slots) < 1:
                return _err(_("auto-unlock holds the last key; add a passphrase first"), 409)
            for s in slots:
                _run("clevis", "luks", "unbind", "-f", "-d", device, "-s", str(s))
        elif os.path.exists(keyfile):
            rc, _x,_x_ = _run("cryptsetup", "open", "--test-passphrase", device, "--key-file", keyfile)
            if rc == 0:
                if len(c["slots"]) <= 1:
                    return _err(_("auto-unlock holds the last key; add a passphrase first"), 409)
                rc, out, e = _run("cryptsetup", "luksRemoveKey", "-q", device, "--key-file", keyfile)
                if rc:
                    return _err(_("could not remove the auto-unlock key: %(reason)s", reason=(e or out).strip()), 500)
    # Gone container (stale entry) or key removed: drop the key file and entry
    if os.path.exists(keyfile):
        os.remove(keyfile)
    _write_crypttab([l for l in _crypttab() if not (isinstance(l, dict) and l["device"] == f"UUID={uuid}")])
    return jsonify({"ok": True})
