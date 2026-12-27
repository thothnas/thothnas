#!/usr/bin/env python3
"""Docker Compose module"""

import os
import re
import json
import time
import fnmatch
import logging
import random
import subprocess
import shutil
import urllib.request
from datetime import datetime

import yaml
from flask import Blueprint, render_template, request, jsonify

from auth import login_required
from db import get_db, get_setting, get_settings, set_setting
from scheduler import sync_cron, valid_cron
from tasks import start_task, run_command, task_response
from features import Feature, container, container_name, guard_blueprint, not_on_arm32, register
from i18n import N_, gettext as _, ngettext
from restore import WriteTask, register_apply
from modules import containerd, dockerpull, imageupdates, svc

logger = logging.getLogger(__name__)
compose_bp = Blueprint("compose", __name__)


DOCKER_COMPOSE_PLUGINS = ("/usr/libexec/docker/cli-plugins/docker-compose",
                          "/usr/lib/docker/cli-plugins/docker-compose",
                          "/usr/local/lib/docker/cli-plugins/docker-compose")


def _docker_in_use() -> str:
    try:
        r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    names = r.stdout.split() if r.returncode == 0 else []
    if not names:
        return ""
    return ngettext("%(num)s container is running (%(names)s); stop it first",
                    "%(num)s containers are running (%(names)s); stop them first",
                    len(names), names=', '.join(names[:5]) + (', ...' if len(names) > 5 else ''))


def _docker_ready() -> bool:
    # Docker from the distribution (docker.io) works too, as long as the
    # compose plugin is there; rsync is for app data backups
    return bool(shutil.which("docker") and shutil.which("rsync")
                and any(os.path.exists(p) for p in DOCKER_COMPOSE_PLUGINS))


_ARM32 = not_on_arm32("most app images are no longer built for them")


def _docker_unavailable() -> str:
    # In an LXC container Docker works once the host allows nesting
    if container() in ("docker", "podman"):
        return _("ThothNAS is running in %(name)s, and Docker can't run inside one", name=container_name())
    return _ARM32()


def _dpkg_arch() -> str:
    try:
        return subprocess.run(["dpkg", "--print-architecture"], capture_output=True,
                              text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _ubuntu() -> bool:
    try:
        with open("/etc/os-release") as f:
            return any(line.strip() in ("ID=ubuntu", "ID_LIKE=ubuntu") or
                       (line.startswith("ID_LIKE=") and "ubuntu" in line) for line in f)
    except OSError:
        return False


# download.docker.com builds for these only; elsewhere (riscv64, say) Docker
# comes from the distribution, whose compose plugin Debian and Ubuntu name differently
DOCKER_REPO_ARCHES = ("amd64", "arm64", "armhf", "ppc64el", "s390x")
DOCKER_FROM_REPO = _dpkg_arch() in DOCKER_REPO_ARCHES

# rsync copies app data for stack backups and restores
if DOCKER_FROM_REPO:
    FEATURE = register(Feature(
        id="docker", name="Docker", section=N_("Containers"), icon="fab fa-docker",
        description=N_("Docker Engine and the compose plugin, from Docker's official repository."),
        packages=["docker-ce", "docker-ce-cli", "containerd.io",
                  "docker-buildx-plugin", "docker-compose-plugin", "rsync"],
        services=["docker"],
        pre_install="compose/docker_repo.yml",
        post_install="compose/docker_version.yml",
        post_uninstall="compose/docker_repo_remove.yml",
        install_note=N_("Adds Docker's apt repository (download.docker.com) and removes conflicting "
                        "distribution packages such as docker.io."),
        ready=_docker_ready,
        in_use=_docker_in_use,
        unavailable=_docker_unavailable,
    ))
else:
    FEATURE = register(Feature(
        id="docker", name="Docker", section=N_("Containers"), icon="fab fa-docker",
        description=N_("Docker Engine and the compose plugin, from the distribution "
                       "(Docker's own repository has no packages for this processor)."),
        packages=["docker.io", "docker-buildx",
                  "docker-compose-v2" if _ubuntu() else "docker-compose", "rsync"],
        services=["docker"],
        post_install="compose/docker_version.yml",
        install_note=N_("Most app images (Jellyfin, Immich, Nextcloud...) aren't built for this "
                        "processor, so pulling them fails. Base images such as debian, ubuntu and "
                        "alpine work, and so do images you build yourself."),
        ready=_docker_ready,
        in_use=_docker_in_use,
        unavailable=_docker_unavailable,
    ))
guard_blueprint(compose_bp, "docker")

GLOBAL_ENV_FILE = "/etc/thothnas/compose-global.env"
DAEMON_JSON = "/etc/docker/daemon.json"
DOCKER_DROPIN = "/etc/systemd/system/docker.service.d/thothnas-root.conf"
EXAMPLES_URL = "https://github.com/OpenMediaVault-Plugin-Developers/packages/raw/master/compose-files"
IMPORT_SCAN_DEPTH = 4
COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
OVERRIDE_NAMES = ("compose.override.yaml", "compose.override.yml",
                  "docker-compose.override.yaml", "docker-compose.override.yml")
# Host paths never copied by app-data backups
BACKUP_SKIP = ("/", "/etc", "/dev", "/proc", "/sys", "/run", "/var/run", "/tmp", "/boot",
               "/usr", "/lib", "/bin", "/sbin", "/var/lib/docker", "/var/lib/containerd")

SETTINGS_DEFAULTS = {
    "compose_dir": "/opt/stacks",
    "data_dir": "",
    "backup_dir": "",
    "backup_max_gb": "1",
    "docker_storage": "/var/lib/docker",
    # until it's set, the folder containerd is using
    "containerd_storage": "",
    "log_max_mb": "50",
    "live_restore": "0",
    # images a scheduled job pulls at a time: fewer are less likely to be throttled
    "pull_parallel": "2",
    # the stacks' Pull and Update buttons skip images built here (jobs have their own)
    "skip_local": "0",
}

_examples_cache = {"ts": 0, "data": []}


def _settings():
    s = dict(SETTINGS_DEFAULTS)
    s.update({k: v for k, v in get_settings("compose.").items() if v is not None})
    s["containerd_storage"] = s["containerd_storage"] or containerd.current_root()
    return s


def _docker(args, timeout=30, input=None):
    """Run a docker command, return (stdout, stderr, returncode)."""
    try:
        r = subprocess.run(["docker"] + args, capture_output=True, text=True,
                           timeout=timeout, input=input)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except FileNotFoundError:
        return "", "docker not found on PATH", 1
    except Exception as e:
        return "", str(e), 1


def _docker_jsonl(args, timeout=30):
    """Run a docker command with --format '{{json .}}', return parsed list."""
    out, err, rc = _docker(args + ["--format", "{{json .}}"], timeout=timeout)
    if rc != 0:
        raise RuntimeError(err or "docker command failed")
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def _result(out, err, rc):
    return jsonify({"ok": rc == 0, "stdout": out, "stderr": err})


# --- Stack files / command line ---

def _find_compose_file(path):
    for n in COMPOSE_NAMES:
        p = os.path.join(path, n)
        if os.path.isfile(p):
            return p
    # Folder-named layout: <dir>/<dir>.yml
    for ext in (".yml", ".yaml"):
        p = os.path.join(path, os.path.basename(path.rstrip("/")) + ext)
        if os.path.isfile(p):
            return p
    return None


def _link_compose_file(path):
    """Folder-named stacks (<dir>/<dir>.yml) get a compose.yml link to that file,
    so docker compose run by hand in the folder finds it. Stacks made elsewhere
    don't always have one."""
    if any(os.path.lexists(os.path.join(path, n)) for n in COMPOSE_NAMES):
        return
    main = _find_compose_file(path)
    if not main:
        return
    try:
        os.symlink(os.path.basename(main), os.path.join(path, "compose.yml"))
    except OSError as e:
        logger.warning("Cannot link compose.yml in %s: %s", path, e)


def _find_override(path):
    for n in OVERRIDE_NAMES:
        p = os.path.join(path, n)
        if os.path.isfile(p):
            return p
    return None


def _find_env(path):
    for n in (".env", os.path.basename(path.rstrip("/")) + ".env"):
        p = os.path.join(path, n)
        if os.path.isfile(p):
            return p
    return None


def _write_global_env():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT name, value FROM compose_env_vars WHERE scope='global' ORDER BY name"
        ).fetchall()
    try:
        if not rows:
            if os.path.exists(GLOBAL_ENV_FILE):
                os.unlink(GLOBAL_ENV_FILE)
            return
        # Root's alone before anything is in it: these are often passwords
        svc.write_file(GLOBAL_ENV_FILE, "".join(f"{r['name']}={r['value'] or ''}\n" for r in rows),
                       0o600, makedirs=True)
    except Exception as e:
        logger.error("Cannot write %s: %s", GLOBAL_ENV_FILE, e)


def _compose_base(path):
    """docker compose argument list (files + env files) for a stack directory."""
    args = ["docker", "compose"]
    main = _find_compose_file(path)
    if main:
        args += ["-f", main]
        ovr = _find_override(path)
        if ovr:
            args += ["-f", ovr]
    # An explicit --env-file disables implicit .env loading, so pass the stack env too
    env = _find_env(path)
    if os.path.isfile(GLOBAL_ENV_FILE):
        args += ["--env-file", GLOBAL_ENV_FILE]
        if env:
            args += ["--env-file", env]
    elif env and not env.endswith("/.env"):
        args += ["--env-file", env]
    return args


def _compose_cmd(path, *args, timeout=120):
    """Run docker compose command in given directory."""
    if not os.path.isdir(path):
        return "", f"Directory does not exist: {path}", 1
    try:
        result = subprocess.run(
            _compose_base(path) + list(args),
            capture_output=True, text=True, timeout=timeout, cwd=path
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except FileNotFoundError:
        return "", "docker not found on PATH", 1
    except Exception as e:
        return "", str(e), 1


def _compose_task(task, path, *args):
    if not os.path.isdir(path):
        task.write(f"Directory does not exist: {path}\n")
        return 1
    if not _fill_placeholders(path, task.write):
        return 1
    cmd = _compose_base(path) + list(args)
    # pull and up download images: Compose's JSON progress becomes bars
    if args and args[0] in ("pull", "up") and dockerpull.compose_json_supported():
        return run_command(task, cmd[:2] + ["--progress", "json"] + cmd[2:], cwd=path,
                           shown=" ".join(cmd), lines=dockerpull.compose_lines(task))
    return run_command(task, cmd, cwd=path)


def _fill_placeholders(path, write) -> bool:
    """Fill in placeholders left in a stack's compose, override and env files
    (a stack saved before they were filled in on save, or a file edited by
    hand) before docker compose reads them. False when one can't be filled."""
    with get_db() as conn:
        row = conn.execute("SELECT name FROM compose_files WHERE path = ?", (path,)).fetchone()
    stack = {"name": row["name"] if row else os.path.basename(path.rstrip("/"))}
    files = [f for f in (_find_compose_file(path), _find_override(path)) if f]
    files += [os.path.join(path, n) for n in sorted(os.listdir(path)) if n.endswith(".env")]
    for f in files:
        try:
            with open(f) as fh:
                text = fh.read()
            filled = _render_saved(stack, f, text)
        except ValueError as e:
            write(f"{os.path.basename(f)}: {e}\n")
            return False
        except OSError:
            continue
        if filled != text:
            with open(f, "w") as fh:
                fh.write(filled)
            write(f"Filled in the placeholders in {os.path.basename(f)}\n")
    return True


def _stack(file_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM compose_files WHERE id = ?", (file_id,)).fetchone()
    return dict(row) if row else None


def _running_services(path):
    out, _x, rc = _compose_cmd(path, "ps", "--status", "running", "-q", timeout=30)
    return [l for l in out.splitlines() if l.strip()] if rc == 0 else []


def _safe_name(path, name):
    """Resolve name inside path, refusing traversal."""
    full = os.path.realpath(os.path.join(path, name))
    root = os.path.realpath(path)
    if full != root and not full.startswith(root + os.sep):
        raise ValueError(_("Invalid file name"))
    return full


def _render_placeholders(body, name):
    s = _settings()
    body = body.replace("CHANGE_TO_COMPOSE_NAME", name)
    if s["data_dir"]:
        body = body.replace("CHANGE_TO_COMPOSE_DATA_PATH", s["data_dir"].rstrip("/"))
    try:
        tz = open("/etc/timezone").read().strip()
    except Exception:
        link = os.path.realpath("/etc/localtime")
        tz = link.split("/zoneinfo/", 1)[1] if "/zoneinfo/" in link else "Etc/UTC"
    body = re.sub(r"\$\{\{\s*tz\s*\}\}", tz, body)

    def uid(m):
        import pwd
        try:
            return str(pwd.getpwnam(m.group(1)).pw_uid)
        except KeyError:
            return m.group(0)

    def gid(m):
        import grp
        try:
            return str(grp.getgrnam(m.group(1)).gr_gid)
        except KeyError:
            return m.group(0)

    body = re.sub(r'\$\{\{\s*uid:"([^"]+)"\s*\}\}', uid, body)
    body = re.sub(r'\$\{\{\s*gid:"([^"]+)"\s*\}\}', gid, body)
    used = {p for p, _x in _used_host_ports()}
    claimed = set()

    def nfp(m):
        port = int(m.group(1))
        while port <= 65535:
            if port not in used and port not in claimed:
                claimed.add(port)
                return str(port)
            port += 1
        return m.group(0)

    return re.sub(r"\$\{\{\s*nfp:\s*(\d+)\s*\}\}", nfp, body)


@compose_bp.route("/")
@login_required
def index():
    with get_db() as conn:
        files = conn.execute("SELECT * FROM compose_files ORDER BY name").fetchall()
        jobs = conn.execute(
            "SELECT j.*, f.name as file_name FROM compose_jobs j "
            "LEFT JOIN compose_files f ON j.file_id = f.id ORDER BY j.name"
        ).fetchall()
        global_env = conn.execute(
            "SELECT * FROM compose_env_vars WHERE scope='global' ORDER BY name"
        ).fetchall()
        dockerfiles = conn.execute("SELECT * FROM compose_dockerfiles ORDER BY name").fetchall()
    for f in files:
        if os.path.isdir(f["path"]):
            _link_compose_file(f["path"])
    return render_template(
        "compose/index.html",
        files=[dict(f) for f in files],
        jobs=[dict(j) for j in jobs],
        global_env=[dict(e) for e in global_env],
        dockerfiles=[_with_disk_body(d) for d in dockerfiles],
        settings=_settings(),
    )


# --- Settings / docker daemon ---

@compose_bp.route("/api/settings")
@login_required
def get_compose_settings():
    # The folder saved may not have been applied yet
    return jsonify({**_settings(), "containerd_current": containerd.current_root()})


@compose_bp.route("/api/settings", methods=["PUT"])
@login_required
def save_compose_settings():
    d = request.json or {}
    if "pull_parallel" in d and not re.fullmatch(r"[1-9]|1[0-9]|20", str(d["pull_parallel"]).strip()):
        return jsonify({"error": _("Images pulled at a time must be a number from 1 to 20")}), 400
    docker_storage = str(d.get("docker_storage") or "").strip()
    if docker_storage and (not docker_storage.startswith("/") or not docker_storage.isprintable()):
        return jsonify({"error": _("Absolute path required")}), 400
    if str(d.get("containerd_storage") or "").strip():
        path = str(d["containerd_storage"]).strip()
        err = containerd.path_error(path)
        if err:
            return jsonify({"error": err}), 400
        d["containerd_storage"] = os.path.normpath(path)
    for k in SETTINGS_DEFAULTS:
        if k in d:
            v = d[k]
            if isinstance(v, bool):
                v = "1" if v else "0"
            set_setting(f"compose.{k}", str(v).strip())
    return jsonify({"ok": True})


@compose_bp.route("/api/docker/apply", methods=["POST"])
@login_required
def apply_docker_settings():
    try:
        _daemon_config()
    except ValueError as e:
        return jsonify({"error": str(e)}), 500
    err = containerd.move_error(_settings()["containerd_storage"])
    if err:
        return jsonify({"error": err}), 400
    return task_response(start_task("Apply docker settings", write_docker_settings))


def _daemon_config() -> dict:
    """daemon.json with ThothNAS's settings merged into what's there."""
    s = _settings()
    try:
        with open(DAEMON_JSON) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    except Exception as e:
        raise ValueError(_("Cannot parse %(file)s: %(error)s", file=DAEMON_JSON, error=e))
    if s["docker_storage"]:
        cfg["data-root"] = s["docker_storage"]
    if s["log_max_mb"] and int(s["log_max_mb"]) > 0:
        cfg.setdefault("log-opts", {})["max-size"] = f"{int(s['log_max_mb'])}m"
    else:
        cfg.get("log-opts", {}).pop("max-size", None)
    cfg["live-restore"] = s["live_restore"] == "1"
    return cfg


def _write_docker_dropin(root):
    """Have Docker wait for the disk its data-root is on, so it never starts
    without its data and fills the system disk underneath instead."""
    if os.path.normpath(root) == SETTINGS_DEFAULTS["docker_storage"]:
        if not os.path.exists(DOCKER_DROPIN):
            return
        os.unlink(DOCKER_DROPIN)
    elif not svc.write_file(DOCKER_DROPIN, f"""# Written by ThothNAS (Compose, Settings tab)
[Unit]
After=zfs-mount.service
RequiresMountsFor={svc.sd_quote(root, exec_line=False)}
""", makedirs=True):
        return
    svc.systemctl("daemon-reload")


def _restart_docker(task) -> int:
    containerd.allow_docker_start()
    return run_command(task, ["systemctl", "restart", "docker"])


def write_docker_settings(task) -> int:
    try:
        cfg = _daemon_config()
    except ValueError as e:
        task.write(f"{e}\n")
        return 1
    rc, stopped = containerd.apply(task, _settings()["containerd_storage"])
    if rc:
        return rc
    os.makedirs(os.path.dirname(DAEMON_JSON), exist_ok=True)
    if cfg.get("data-root"):
        os.makedirs(cfg["data-root"], exist_ok=True)
    with open(DAEMON_JSON, "w") as f:
        json.dump(cfg, f, indent=2)
    _write_docker_dropin(cfg.get("data-root") or SETTINGS_DEFAULTS["docker_storage"])
    task.write(f"Wrote {DAEMON_JSON}:\n{json.dumps(cfg, indent=2)}\n\n")
    rc = _restart_docker(task)
    return rc or containerd.start_containers(task, stopped)


@compose_bp.route("/api/docker/restart", methods=["POST"])
@login_required
def restart_docker():
    return task_response(start_task("Restart docker", _restart_docker))


@compose_bp.route("/api/docker/info")
@login_required
def docker_info():
    out, err, rc = _docker(["info", "--format", "{{json .}}"])
    if rc != 0:
        return jsonify({"error": err}), 500
    try:
        info = json.loads(out)
    except json.JSONDecodeError:
        return jsonify({"error": _("Unparseable docker info")}), 500
    ver, _x,_x_ = _docker(["compose", "version", "--short"])
    return jsonify({
        "version": info.get("ServerVersion"), "compose": ver,
        "root": info.get("DockerRootDir"), "driver": info.get("Driver"),
        "containers": info.get("Containers"), "running": info.get("ContainersRunning"),
        "images": info.get("Images"),
    })


@compose_bp.route("/api/bindpath", methods=["POST"])
@login_required
def create_bind_path():
    d = request.json or {}
    path = (d.get("path") or "").strip()
    if not path.startswith("/"):
        return jsonify({"error": _("Absolute path required")}), 400
    try:
        os.makedirs(path, exist_ok=True)
        if d.get("mode"):
            os.chmod(path, int(str(d["mode"]), 8))
        if d.get("owner") or d.get("group"):
            import shutil
            shutil.chown(path, d.get("owner") or None, d.get("group") or None)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True})


# --- Stacks (compose files) ---

@compose_bp.route("/api/files")
@login_required
def list_files():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM compose_files ORDER BY name").fetchall()
    return jsonify([dict(r) for r in rows])


def _insert_stack(name, path, description=None, body=None, env=None):
    with get_db() as conn:
        if conn.execute("SELECT 1 FROM compose_files WHERE name = ?", (name,)).fetchone():
            raise ValueError(_("A stack named '%(name)s' already exists", name=name))
    os.makedirs(path, exist_ok=True)
    compose_path = _find_compose_file(path) or os.path.join(path, "compose.yml")
    if body is not None or not os.path.exists(compose_path):
        with open(compose_path, "w") as f:
            f.write(body if body is not None else "services:\n")
    _link_compose_file(path)
    if env:
        env_path = os.path.join(path, ".env")
        if not os.path.exists(env_path):
            with open(env_path, "w") as f:
                f.write(env)
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO compose_files (name, path, enabled, description) VALUES (?, ?, 1, ?)",
            (name, path, description)
        )
        return cur.lastrowid


def _default_path(name):
    return os.path.join(_settings()["compose_dir"], name)


@compose_bp.route("/api/files", methods=["POST"])
@login_required
def create_file():
    d = request.json or {}
    name = (d.get("name") or "").strip()
    if not name:
        return jsonify({"error": _("name is required")}), 400
    try:
        _insert_stack(_check_name(name), (d.get("path") or "").strip() or _default_path(name), d.get("description"))
    except Exception as e:
        return jsonify({"error": _("Could not create stack: %(error)s", error=e)}), 400
    return jsonify({"ok": True})


@compose_bp.route("/api/files/<int:file_id>", methods=["PUT"])
@login_required
def update_file(file_id):
    d = request.json or {}
    if d.get("path"):
        try:
            os.makedirs(d["path"], exist_ok=True)
        except Exception as e:
            return jsonify({"error": _("Could not create directory: %(error)s", error=e)}), 500
    with get_db() as conn:
        conn.execute(
            "UPDATE compose_files SET name=?, path=?, enabled=?, description=? WHERE id=?",
            (d.get("name"), d.get("path"), 1 if d.get("enabled", True) else 0,
             d.get("description"), file_id)
        )
    return jsonify({"ok": True})


@compose_bp.route("/api/files/<int:file_id>", methods=["DELETE"])
@login_required
def delete_file(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    msgs = []
    if request.args.get("down") == "1":
        out, err, rc = _compose_cmd(row["path"], "down", timeout=300)
        msgs.append(err or out)
    if request.args.get("purge") == "1" and _purgeable(row["path"]):
        import shutil
        shutil.rmtree(row["path"], ignore_errors=True)
        msgs.append(f"Removed {row['path']}")
    with get_db() as conn:
        conn.execute("DELETE FROM compose_files WHERE id = ?", (file_id,))
    return jsonify({"ok": True, "stdout": "\n".join(m for m in msgs if m)})


def _purgeable(path) -> bool:
    """Whether deleting a stack may take its folder too: a folder at least
    two levels down (/srv/ is /srv), and not one of the folders Settings
    keeps every stack, its data or backups in."""
    real = os.path.realpath(path)
    s = _settings()
    kept = {os.path.realpath(s[k]) for k in ("compose_dir", "data_dir", "backup_dir") if s[k]}
    return os.path.isdir(real) and real.count("/") >= 2 and real not in kept and real not in BACKUP_SKIP


def _render_saved(row, filename, content):
    """Placeholders in a stack's compose, override and env files are filled
    in when they're saved, as for examples: CHANGE_TO_COMPOSE_NAME,
    CHANGE_TO_COMPOSE_DATA_PATH, ${{ tz }}, ${{ uid:"user" }},
    ${{ gid:"group" }} and ${{ nfp:8080 }}. Other files are saved as they are."""
    base = os.path.basename(filename)
    if not (base.endswith(".env") or re.match(r"^(docker-)?compose.*\.ya?ml$", base)):
        return content
    if "CHANGE_TO_COMPOSE_" not in content and "${{" not in content:
        return content
    if "CHANGE_TO_COMPOSE_DATA_PATH" in content and not _settings()["data_dir"]:
        raise ValueError("CHANGE_TO_COMPOSE_DATA_PATH needs a data directory: set one under Settings, "
                         "or replace it with a folder yourself")
    return _render_placeholders(content, row["name"])


@compose_bp.route("/api/files/<int:file_id>/content")
@login_required
def get_file_content(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    path = _find_compose_file(row["path"]) or os.path.join(row["path"], "compose.yml")
    try:
        content = open(path).read() if os.path.exists(path) else "services:\n"
        return jsonify({"content": content, "path": path})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/files/<int:file_id>/content", methods=["PUT"])
@login_required
def save_file_content(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    content = (request.json or {}).get("content", "")
    path = _find_compose_file(row["path"]) or os.path.join(row["path"], "compose.yml")
    try:
        content = _render_saved(row, path, content)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    try:
        os.makedirs(row["path"], exist_ok=True)
        with open(path, "w") as f:
            f.write(content)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/files/<int:file_id>/files")
@login_required
def list_stack_files(file_id):
    """Text files in the stack directory that can be edited (env, override, configs...)."""
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    files = []
    links = _folder_links(row["path"])
    if os.path.isdir(row["path"]):
        for entry in sorted(os.listdir(row["path"])):
            full = os.path.join(row["path"], entry)
            # Links are shown on the file they point to, so each file is listed (and edited) once.
            if os.path.islink(full) or not os.path.isfile(full) or os.path.getsize(full) >= 1024 * 1024:
                continue
            files.append({"name": entry, "size": os.path.getsize(full), "links": links.get(entry, [])})
    compose = _find_compose_file(row["path"])
    return jsonify({
        "path": row["path"],
        "files": files,
        "compose": os.path.basename(os.path.realpath(compose)) if compose else "",
    })


def _folder_links(path):
    """{file: [names of symlinks in the folder pointing at it]}, e.g. compose.yml -> <name>.yml."""
    out = {}
    if not os.path.isdir(path):
        return out
    root = os.path.realpath(path)
    for entry in sorted(os.listdir(path)):
        full = os.path.join(path, entry)
        if os.path.islink(full):
            target = os.path.realpath(full)
            if os.path.dirname(target) == root and os.path.isfile(target):
                out.setdefault(os.path.basename(target), []).append(entry)
    return out


@compose_bp.route("/api/files/<int:file_id>/file")
@login_required
def read_stack_file(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    try:
        path = _safe_name(row["path"], request.args.get("name", ""))
        content = open(path).read() if os.path.exists(path) else ""
        return jsonify({"content": content, "path": path})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@compose_bp.route("/api/files/<int:file_id>/file", methods=["PUT"])
@login_required
def write_stack_file(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    d = request.json or {}
    try:
        path = _safe_name(row["path"], d.get("name", ""))
        content = _render_saved(row, path, d.get("content", ""))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(content)
        return jsonify({"ok": True, "path": path})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@compose_bp.route("/api/files/<int:file_id>/file", methods=["DELETE"])
@login_required
def delete_stack_file(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    try:
        path = _safe_name(row["path"], request.args.get("name", ""))
        compose = _find_compose_file(row["path"])
        if compose and path == os.path.realpath(compose):
            return jsonify({"error": _("Refusing to delete the compose file")}), 400
        # Remove links to the file too, or they are left pointing at nothing.
        for link in _folder_links(row["path"]).get(os.path.basename(path), []):
            os.unlink(os.path.join(row["path"], link))
        os.unlink(path)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


_TASK_COMMANDS = {
    "up": ["up", "-d"],
    "down": ["down"],
    "pull": ["pull"],
    "build": ["build", "--pull"],
    "restart": ["restart"],
    "stop": ["stop"],
    "start": ["start"],
}
_SYNC_COMMANDS = {
    "logs": ["logs", "--tail=200", "--timestamps"],
    "ps": ["ps", "-a"],
    "config": ["config"],
    "images": ["images"],
    "top": ["top"],
}


def _stack_command(task, row, cmd):
    if cmd in ("pull", "update"):
        services = []
        if os.path.isdir(row["path"]):
            services = _pull_services(row["path"], task.write, _settings()["skip_local"] == "1")
        rc = 0 if services is None else _compose_task(task, row["path"], "pull", *services)
        if rc != 0 or cmd == "pull":
            return rc
        return _compose_task(task, row["path"], "up", "-d", "--remove-orphans")
    return _compose_task(task, row["path"], *_TASK_COMMANDS[cmd])


@compose_bp.route("/api/files/<int:file_id>/command", methods=["POST"])
@login_required
def file_command(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    cmd = (request.json or {}).get("command")
    if cmd in _SYNC_COMMANDS:
        msgs = []
        if os.path.isdir(row["path"]) and not _fill_placeholders(row["path"], msgs.append):
            return _result("", "".join(msgs), 1)
        out, err, rc = _compose_cmd(row["path"], *_SYNC_COMMANDS[cmd])
        return _result(out, err, rc)
    if cmd in _TASK_COMMANDS or cmd == "update":
        return task_response(start_task(f"{row['name']}: {cmd}", lambda t: _stack_command(t, row, cmd)))
    return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400


@compose_bp.route("/api/files/command", methods=["POST"])
@login_required
def files_command():
    """Run a command on several stacks (all when ids is empty)."""
    d = request.json or {}
    cmd = d.get("command")
    if cmd not in _TASK_COMMANDS and cmd != "update":
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    ids = d.get("ids") or []
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM compose_files ORDER BY name").fetchall()]
    rows = [r for r in rows if not ids or r["id"] in ids]

    def job(task):
        failed = 0
        for row in rows:
            task.write(f"\n=== {row['name']} ===\n")
            if _stack_command(task, row, cmd) != 0:
                failed += 1
        return 1 if failed else 0

    return task_response(start_task(f"{cmd} {'all stacks' if not ids else f'{len(rows)} stacks'}", job))


@compose_bp.route("/api/files/<int:file_id>/services")
@login_required
def list_services(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify([])
    out, _x, rc = _compose_cmd(row["path"], "ps", "-a", "--format", "json")
    if rc != 0:
        return jsonify([])
    try:
        data = json.loads(out) if out.startswith("[") else [json.loads(line) for line in out.splitlines() if line]
    except Exception:
        data = []
    # Include services defined but never created
    cfg_out, _x, rc = _compose_cmd(row["path"], "config", "--services")
    if rc == 0:
        known = {s.get("Service") for s in data}
        data += [{"Service": s, "State": "not created", "Name": ""} for s in cfg_out.splitlines()
                 if s and s not in known]
    return jsonify(data)


@compose_bp.route("/api/files/<int:file_id>/services/<service>/command", methods=["POST"])
@login_required
def service_command(file_id, service):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    cmd = (request.json or {}).get("command")
    if cmd == "logs":
        return _result(*_compose_cmd(row["path"], "logs", "--tail=300", "--timestamps", service))
    valid = {"start": ["start"], "stop": ["stop"], "restart": ["restart"], "pull": ["pull"],
             "up": ["up", "-d"], "recreate": ["up", "-d", "--force-recreate"], "rm": ["rm", "-sf"]}
    if cmd not in valid:
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    return task_response(start_task(f"{row['name']}/{service}: {cmd}",
                                    lambda t: _compose_task(t, row["path"], *valid[cmd], service)))


# --- Stack sources: examples, URL, container, existing folders ---

@compose_bp.route("/api/examples")
@login_required
def list_examples():
    if time.time() - _examples_cache["ts"] > 3600 or not _examples_cache["data"]:
        try:
            req = urllib.request.Request(f"{EXAMPLES_URL}/list.json", headers={"User-Agent": "ThothNAS/1.0"})
            with urllib.request.urlopen(req, timeout=15) as r:
                _examples_cache["data"] = json.loads(r.read().decode())
                _examples_cache["ts"] = time.time()
        except Exception as e:
            return jsonify({"error": _("Could not fetch example list: %(error)s", error=e)}), 502
    return jsonify(_examples_cache["data"])


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ThothNAS/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", "replace")


@compose_bp.route("/api/files/from-example", methods=["POST"])
@login_required
def create_from_example():
    d = request.json or {}
    example = (d.get("example") or "").strip()
    name = (d.get("name") or example).strip()
    if not re.match(r"^[\w.-]+$", example or "") or not name:
        return jsonify({"error": _("example and name required")}), 400
    try:
        body = _fetch(f"{EXAMPLES_URL}/{example}/{example}.yml")
        try:
            env = _fetch(f"{EXAMPLES_URL}/{example}/{example}.env")
        except Exception:
            env = ""
        if "CHANGE_TO_COMPOSE_DATA_PATH" in body + env and not _settings()["data_dir"]:
            return jsonify({"error": _("This example keeps its data in the data directory: set one under Settings first")}), 400
        _insert_stack(name, (d.get("path") or "").strip() or _default_path(name), d.get("description"),
                      _render_placeholders(body, name), _render_placeholders(env, name) if env.strip() else None)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@compose_bp.route("/api/files/from-url", methods=["POST"])
@login_required
def create_from_url():
    d = request.json or {}
    url, name = (d.get("url") or "").strip(), (d.get("name") or "").strip()
    if not url.startswith(("http://", "https://")) or not name:
        return jsonify({"error": _("http(s) URL and name required")}), 400
    try:
        body = _fetch(url)
        # An env_file pointing elsewhere would break the stack; leave it for the user to fix
        body = re.sub(r"^(\s*)(?!#)(env_file:)", r"\1#\2", body, flags=re.M)
        _insert_stack(name, (d.get("path") or "").strip() or _default_path(name), d.get("description"),
                      _render_placeholders(body, name))
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


def _autocompose(container):
    out, err, rc = _docker(["inspect", container])
    if rc != 0:
        raise RuntimeError(err)
    c = json.loads(out)[0]
    cfg, host = c.get("Config", {}), c.get("HostConfig", {})
    img_out, _x,_x_ = _docker(["image", "inspect", cfg.get("Image", "")])
    try:
        img_cfg = json.loads(img_out)[0].get("Config", {}) or {}
    except Exception:
        img_cfg = {}

    svc = {"image": cfg.get("Image"), "container_name": c.get("Name", "").lstrip("/")}
    restart = (host.get("RestartPolicy") or {}).get("Name")
    if restart and restart != "no":
        svc["restart"] = restart
    env = [e for e in (cfg.get("Env") or []) if e not in (img_cfg.get("Env") or [])]
    if env:
        svc["environment"] = env
    ports = []
    for cport, binds in (host.get("PortBindings") or {}).items():
        port, _x, proto = cport.partition("/")
        for b in binds or []:
            hp = b.get("HostPort") or port
            ip = b.get("HostIp")
            spec = f"{ip}:{hp}:{port}" if ip and ip not in ("0.0.0.0", "::") else f"{hp}:{port}"
            ports.append(spec + ("/udp" if proto == "udp" else ""))
    if ports:
        svc["ports"] = ports
    vols = []
    for m in c.get("Mounts") or []:
        src = m.get("Source") if m.get("Type") == "bind" else m.get("Name")
        if not src:
            continue
        vols.append(f"{src}:{m.get('Destination')}" + ("" if m.get("RW", True) else ":ro"))
    if vols:
        svc["volumes"] = vols
    mode = host.get("NetworkMode", "default")
    networks = [n for n in (c.get("NetworkSettings", {}).get("Networks") or {}) if n not in ("bridge",)]
    if mode in ("host", "none") or mode.startswith("container:"):
        svc["network_mode"] = mode
        networks = []
    elif networks:
        svc["networks"] = networks
    labels = {k: v for k, v in (cfg.get("Labels") or {}).items()
              if not k.startswith("com.docker.compose.") and (img_cfg.get("Labels") or {}).get(k) != v}
    if labels:
        svc["labels"] = labels
    if cfg.get("Cmd") and cfg.get("Cmd") != img_cfg.get("Cmd"):
        svc["command"] = cfg["Cmd"]
    if cfg.get("Entrypoint") and cfg.get("Entrypoint") != img_cfg.get("Entrypoint"):
        svc["entrypoint"] = cfg["Entrypoint"]
    if cfg.get("User") and cfg.get("User") != img_cfg.get("User"):
        svc["user"] = cfg["User"]
    if cfg.get("WorkingDir") and cfg.get("WorkingDir") != img_cfg.get("WorkingDir"):
        svc["working_dir"] = cfg["WorkingDir"]
    if host.get("Privileged"):
        svc["privileged"] = True
    for key, src in (("cap_add", "CapAdd"), ("cap_drop", "CapDrop"), ("dns", "Dns"), ("extra_hosts", "ExtraHosts")):
        if host.get(src):
            svc[key] = host[src]
    devices = [f"{d['PathOnHost']}:{d['PathInContainer']}" for d in host.get("Devices") or []]
    if devices:
        svc["devices"] = devices

    name = re.sub(r"[^\w.-]", "_", svc["container_name"]) or "app"
    doc = {"services": {name: {k: v for k, v in svc.items() if v not in (None, "", [], {})}}}
    if networks:
        doc["networks"] = {n: {"external": True} for n in networks}
    header = f"# Generated by ThothNAS from container '{svc['container_name']}' on {datetime.now():%Y-%m-%d %H:%M}\n"
    return header + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)


@compose_bp.route("/api/autocompose/<container>")
@login_required
def autocompose_preview(container):
    try:
        return jsonify({"content": _autocompose(container)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@compose_bp.route("/api/files/from-container", methods=["POST"])
@login_required
def create_from_container():
    d = request.json or {}
    container, name = (d.get("container") or "").strip(), (d.get("name") or "").strip()
    if not container or not name:
        return jsonify({"error": _("container and name required")}), 400
    try:
        body = d.get("content") or _autocompose(container)
        _insert_stack(name, (d.get("path") or "").strip() or _default_path(name), d.get("description"), body)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@compose_bp.route("/api/files/import-scan", methods=["POST"])
@login_required
def import_scan():
    base = ((request.json or {}).get("path") or _settings()["compose_dir"]).strip()
    if not os.path.isdir(base):
        return jsonify({"error": _("%(path)s is not a directory", path=base)}), 400
    with get_db() as conn:
        known_paths = {os.path.realpath(r["path"]) for r in conn.execute("SELECT path FROM compose_files")}
        known_names = {r["name"] for r in conn.execute("SELECT name FROM compose_files")}
    found = []
    for d, f in _scan_folders(base, _find_compose_file):
        found.append({
            "path": d,
            "name": os.path.basename(d),
            "file": os.path.basename(f),
            "registered": os.path.realpath(d) in known_paths,
            "name_taken": os.path.basename(d) in known_names,
        })
    return jsonify(found)


def _check_name(name):
    if not re.fullmatch(r"[\w][\w.-]*", str(name or "")):
        raise ValueError(_("names may use letters, digits, '.', '_' and '-'"))
    return name


def _copy_in(src, dest):
    """Copy an imported folder to dest and return dest. A folder already there is used as is."""
    src, dest = os.path.realpath(src), os.path.realpath(dest)
    if src == dest:
        return dest
    if dest.startswith(src + os.sep):
        raise ValueError(_("can't copy %(path)s into a folder inside itself", path=src))
    if os.path.lexists(dest):
        raise ValueError(_("%(path)s already exists", path=dest))
    shutil.copytree(src, dest, symlinks=True)
    # Links into the old folder (compose.yml -> /old/<name>.yml) are made relative, so they follow the copy.
    for d, dirs, names in os.walk(dest):
        for n in dirs + names:
            p = os.path.join(d, n)
            if os.path.islink(p):
                target = os.readlink(p)
                if os.path.isabs(target) and (target == src or target.startswith(src + os.sep)):
                    new = os.path.join(dest, os.path.relpath(target, src))
                    os.unlink(p)
                    os.symlink(os.path.relpath(new, d), p)
    return dest


def _scan_folders(base, find):
    """(folder, file) for base and the folders under it where find(folder) returns a file."""
    base = base.rstrip("/") or "/"
    depth0 = base.count(os.sep)
    found = []
    for d, dirs, _files in os.walk(base):
        f = find(d)
        if f:
            found.append((d, f))
            # A stack's own folders hold its data, which can be huge; stacks don't nest.
            if d != base:
                dirs[:] = []
                continue
        # Folders of folders of stacks are common; deeper than that is container data.
        if d.count(os.sep) - depth0 >= IMPORT_SCAN_DEPTH:
            dirs[:] = []
        else:
            dirs[:] = sorted(x for x in dirs if not x.startswith("."))
    return sorted(found)


@compose_bp.route("/api/files/import", methods=["POST"])
@login_required
def import_folders():
    d = request.json or {}
    added, errors = [], []
    for it in d.get("items") or []:
        try:
            if not _find_compose_file(it["path"]):
                raise ValueError(_("no compose file found"))
            with get_db() as conn:
                if conn.execute("SELECT 1 FROM compose_files WHERE name = ?", (it["name"],)).fetchone():
                    raise ValueError(_("A stack named '%(name)s' already exists", name=it['name']))
            # The name is a folder under the backup folder too: never ../ or a line break
            _check_name(it["name"])
            path = it["path"]
            if d.get("copy"):
                path = _copy_in(path, _default_path(it["name"]))
            _insert_stack(it["name"], path, it.get("description"))
            added.append(it["name"])
        except Exception as e:
            errors.append(f"{it.get('name')}: {e}")
    return jsonify({"ok": not errors, "added": added, "stderr": "\n".join(errors)})


# --- Global Env Vars ---

def _env_error(d) -> str:
    """Every stack reads these from one file: a line break would add a variable of its own."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(d.get("name") or "")):
        return _("Valid variable name required")
    if re.search(r"[\r\n\x00]", str(d.get("value") or "")):
        return _("the value is one line")
    return ""

@compose_bp.route("/api/env")
@login_required
def list_global_env():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM compose_env_vars WHERE scope='global' ORDER BY name").fetchall()
    return jsonify([dict(r) for r in rows])


@compose_bp.route("/api/env", methods=["POST"])
@login_required
def add_global_env():
    d = request.json or {}
    err = _env_error(d)
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "INSERT INTO compose_env_vars (name, value, scope) VALUES (?, ?, 'global')",
            (d["name"], d.get("value", ""))
        )
    _write_global_env()
    return jsonify({"ok": True})


@compose_bp.route("/api/env/<int:env_id>", methods=["PUT"])
@login_required
def update_global_env(env_id):
    d = request.json or {}
    err = _env_error(d)
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute("UPDATE compose_env_vars SET name = ?, value = ? WHERE id = ?",
                     (d["name"], d.get("value", ""), env_id))
    _write_global_env()
    return jsonify({"ok": True})


@compose_bp.route("/api/env/<int:env_id>", methods=["DELETE"])
@login_required
def delete_global_env(env_id):
    with get_db() as conn:
        conn.execute("DELETE FROM compose_env_vars WHERE id = ?", (env_id,))
    _write_global_env()
    return jsonify({"ok": True})


# --- App data backup / restore ---

def _bind_sources(path):
    """Host paths bind-mounted by a stack (from the resolved compose config)."""
    out, _x, rc = _compose_cmd(path, "config", "--format", "json", timeout=60)
    if rc != 0:
        return []
    try:
        cfg = json.loads(out)
    except json.JSONDecodeError:
        return []
    sources = []
    for service in (cfg.get("services") or {}).values():
        for v in service.get("volumes") or []:
            if isinstance(v, dict) and v.get("type") == "bind" and v.get("source"):
                sources.append(os.path.normpath(v["source"]))
        build = service.get("build")
        if isinstance(build, dict) and build.get("context"):
            sources.append(os.path.normpath(build["context"]))
    return sources


def _du(path):
    out = subprocess.run(["du", "-sb", path], capture_output=True, text=True).stdout
    try:
        return int(out.split()[0])
    except (ValueError, IndexError):
        return 0


def backup_stack(row, write, skip_stop=False):
    s = _settings()
    backup_dir = s["backup_dir"]
    if not backup_dir:
        write("No backup directory set in Compose settings\n")
        return 1
    max_bytes = int(float(s["backup_max_gb"] or 0) * 1024 ** 3)
    stack_dir = os.path.normpath(row["path"])
    paths = [stack_dir]
    for src in _bind_sources(stack_dir):
        if src in BACKUP_SKIP or not os.path.exists(src) or src.startswith(stack_dir + os.sep) or src == stack_dir:
            continue
        if any(src == p or src.startswith(p + os.sep) for p in paths):
            continue
        if max_bytes > 0:
            size = _du(src)
            if size > max_bytes:
                write(f"Skipping {src}: {size / 1024 ** 3:.1f} GB exceeds the {s['backup_max_gb']} GB limit\n")
                continue
        paths = [p for p in paths if not p.startswith(src + os.sep)] + [src]

    dest_root = os.path.join(backup_dir, row["name"])
    os.makedirs(dest_root, exist_ok=True)
    running = _running_services(stack_dir)
    if running and not skip_stop:
        write(f"Stopping {row['name']} ({len(running)} running container(s))\n")
        run_command(_Writer(write), _compose_base(stack_dir) + ["stop"], cwd=stack_dir)
    rc = 0
    try:
        with open(os.path.join(dest_root, "vol.list"), "w") as vl:
            for i, p in enumerate(paths):
                dest = os.path.join(dest_root, str(i))
                os.makedirs(dest, exist_ok=True)
                if os.path.isdir(p):
                    r = run_command(_Writer(write), ["rsync", "-aHAX", "--delete", "--numeric-ids", p + "/", dest + "/"])
                    kind = "dir"
                else:
                    r = run_command(_Writer(write), ["rsync", "-aHAX", "--numeric-ids", p, dest + "/"])
                    kind = "file"
                vl.write(f"{i},{kind},{p}\n")
                rc = rc or r
        with open(os.path.join(dest_root, "backup.info"), "w") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')}\n{row.get('description') or ''}\n")
    finally:
        if running and not skip_stop:
            write(f"Starting {row['name']}\n")
            run_command(_Writer(write), _compose_base(stack_dir) + ["start"], cwd=stack_dir)
    return rc


class _Writer:
    """Adapter so run_command can stream into a plain write() callback."""
    def __init__(self, write):
        self.write = write
        self.proc = None


@compose_bp.route("/api/files/<int:file_id>/backup", methods=["POST"])
@login_required
def backup_stack_now(file_id):
    row = _stack(file_id)
    if not row:
        return jsonify({"error": _("Not found")}), 404
    skip = bool((request.json or {}).get("skip_stop"))
    return task_response(start_task(f"Backup {row['name']}", lambda t: backup_stack(row, t.write, skip)))


def _read_vol_list(root):
    """A backup's vol.list as [(folder, kind, path)].

    Ours are "<n>,dir|file,<path>". Backups copied from another NAS may use the
    two-field layout "<n>,<path>" (a trailing / marks a folder, ",borg,<archive>"
    a borg archive), where folder 0 holds only the stack's compose and env files:
    that entry gets kind "files" and borg ones kind "borg".
    """
    entries = []
    with open(os.path.join(root, "vol.list")) as f:
        for line in f:
            line = line.rstrip("\r\n")
            m = re.match(r"^(\d+),(dir|file),(.+)$", line)
            if m:
                entries.append(m.groups())
                continue
            m = re.match(r"^(\d+),(/.*?)(,borg,[^,]+)?$", line)
            if not m:
                continue
            idx, path, borg = m.groups()
            if borg:
                kind = "borg"
            elif idx == "0":
                kind = "files"
            else:
                kind = "dir" if path.endswith("/") else "file"
            entries.append((idx, kind, path.rstrip("/") or "/"))
    return entries


def _backup_description(root):
    info = os.path.join(root, "backup.info")
    other = os.path.join(root, "omv_file_desc.txt")  # the two-field layout's description file
    try:
        if os.path.isfile(info):
            with open(info) as f:
                return f.read().split("\n", 1)[1].strip() or None
        if os.path.isfile(other):
            with open(other) as f:
                return f.read().strip() or None
    except (OSError, IndexError):
        pass
    return None


@compose_bp.route("/api/backups")
@login_required
def list_app_backups():
    backup_dir = _settings()["backup_dir"]
    result = []
    if not backup_dir or not os.path.isdir(backup_dir):
        return jsonify(result)
    with get_db() as conn:
        stacks = {r["name"]: r["id"] for r in conn.execute("SELECT id, name FROM compose_files")}
    for name in sorted(os.listdir(backup_dir)):
        vl = os.path.join(backup_dir, name, "vol.list")
        if not os.path.isfile(vl):
            continue
        entries = _read_vol_list(os.path.join(backup_dir, name))
        info = os.path.join(backup_dir, name, "backup.info")
        when = open(info).readline().strip() if os.path.exists(info) else \
            datetime.fromtimestamp(os.path.getmtime(vl)).isoformat(timespec="seconds")
        result.append({"name": name, "date": when, "paths": [e[2] for e in entries],
                       "stack_id": stacks.get(name), "borg": any(e[1] == "borg" for e in entries)})
    return jsonify(result)


def _restored_stack_dir(name, recorded):
    """Where a backup holding only the compose files goes: the stack's folder if it is
    registered, the folder it was backed up from if that disk is here, else the default."""
    with get_db() as conn:
        row = conn.execute("SELECT path FROM compose_files WHERE name = ?", (name,)).fetchone()
    if row:
        return row["path"]
    if os.path.isdir(os.path.dirname(recorded)):
        return recorded
    return _default_path(name)


def restore_stack(name, write, start_after=True):
    backup_dir = _settings()["backup_dir"]
    root = os.path.join(backup_dir, name)
    if not os.path.isfile(os.path.join(root, "vol.list")):
        write(f"No backup found for {name}\n")
        return 1
    entries = _read_vol_list(root)
    if any(kind == "borg" for _x, kind,_x_ in entries):
        write(f"{name} was backed up with borg, which this restore can't read. "
              "Extract it with borg by hand.\n")
        return 1
    if not entries:
        write(f"The backup of {name} lists no folders\n")
        return 1
    stack_dir = entries[0][2]
    if entries[0][1] == "files":
        try:
            _check_name(name)
        except ValueError as e:
            write(f"Can't restore {name}: {e}\n")
            return 1
        stack_dir = _restored_stack_dir(name, stack_dir)
    if os.path.isdir(stack_dir) and _find_compose_file(stack_dir):
        write(f"Stopping {name}\n")
        run_command(_Writer(write), _compose_base(stack_dir) + ["down"], cwd=stack_dir)
    rc = 0
    for idx, kind, path in entries:
        src = os.path.join(root, idx)
        if kind == "files":
            # Only the compose, env and override files: leave the rest of the folder alone.
            os.makedirs(stack_dir, exist_ok=True)
            for f in sorted(os.listdir(src)) if os.path.isdir(src) else []:
                if os.path.isfile(os.path.join(src, f)):
                    write(f"Copying {f} to {stack_dir}\n")
                    shutil.copy2(os.path.join(src, f), os.path.join(stack_dir, f))
            continue
        if kind == "dir":
            os.makedirs(path, exist_ok=True)
            r = run_command(_Writer(write), ["rsync", "-aHAX", "--delete", "--numeric-ids", src + "/", path + "/"])
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            r = run_command(_Writer(write), ["rsync", "-aHAX", "--numeric-ids",
                                             os.path.join(src, os.path.basename(path)), path])
        rc = rc or r
    with get_db() as conn:
        exists = conn.execute("SELECT 1 FROM compose_files WHERE name = ?", (name,)).fetchone()
        if not exists:
            conn.execute("INSERT INTO compose_files (name, path, enabled, description) VALUES (?, ?, 1, ?)",
                         (name, stack_dir, _backup_description(root)))
            write(f"Registered stack {name} at {stack_dir}\n")
    if start_after and rc == 0:
        write(f"Starting {name}\n")
        rc = run_command(_Writer(write), _compose_base(stack_dir) + ["up", "-d"], cwd=stack_dir)
    return rc


@compose_bp.route("/api/backups/<name>/restore", methods=["POST"])
@login_required
def restore_app_backup(name):
    start_after = (request.json or {}).get("start", True)
    return task_response(start_task(f"Restore {name}", lambda t: restore_stack(name, t.write, start_after)))


@compose_bp.route("/api/backups/<name>", methods=["DELETE"])
@login_required
def delete_app_backup(name):
    backup_dir = _settings()["backup_dir"]
    root = os.path.join(backup_dir, name)
    if not backup_dir or not os.path.isfile(os.path.join(root, "vol.list")):
        return jsonify({"error": _("Backup not found")}), 404
    import shutil
    shutil.rmtree(root, ignore_errors=True)
    return jsonify({"ok": True})


# --- Jobs ---

JOB_ACTIONS = ("backup", "stop", "pull", "update", "build", "start", "prune")
# A scheduled pull tries again before giving up: registries' rate limits and
# timeouts are usually gone a little later
PULL_ATTEMPTS = 3
PULL_RETRY_DELAY = 30
# Seconds before each retry when the registry is throttling requests, which is
# over much sooner; these retries don't count as failed attempts
THROTTLE_DELAYS = (5, 10, 20, 40, 60)
# Registries such as ghcr.io put it as "toomanyrequests: retry-after: 799.119µs,
# allowed: 44000/minute". Only a wait of under a second counts: a used up pull
# quota (Docker Hub's) takes hours to come back.
THROTTLED_RE = re.compile(r"toomanyrequests.*retry-after: *(?:0s|[0-9.]+(?:n|u|µ|μ|m)s)\b", re.I)


def _job_stacks(job):
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM compose_files WHERE enabled = 1 ORDER BY name")]
    if job.get("file_id"):
        return [r for r in rows if r["id"] == job["file_id"]]
    patterns = [p.strip() for p in (job.get("filter") or "*").split(",") if p.strip()]
    excludes = [p.strip() for p in (job.get("exclude") or "").split(",") if p.strip()]
    return [r for r in rows if any(fnmatch.fnmatch(r["name"], p) for p in patterns)
            and not any(fnmatch.fnmatch(r["name"], p) for p in excludes)]


def _local_only_services(path):
    """(the stack's services, {service: image} for those whose image was built or
    loaded here). Such an image exists but Docker kept no registry digest for it,
    so pulling it can only fail."""
    out, _x, rc = _compose_cmd(path, "config", "--format", "json", timeout=60)
    try:
        services = (json.loads(out).get("services") or {}) if rc == 0 else {}
    except ValueError:
        services = {}
    local = {}
    for name, svc_def in services.items():
        image = (svc_def or {}).get("image")
        if not image:
            continue
        found = imageupdates._docker_json(["image", "inspect", image])
        if found and not found[0].get("RepoDigests"):
            local[name] = image
    return list(services), local


def _pull_services(path, write, skip_local):
    """The services to name after `pull`: [] for all of them, None when every
    image was built here and there is nothing to pull."""
    if not skip_local:
        return []
    services, local = _local_only_services(path)
    if not local:
        return []
    for name, image in sorted(local.items()):
        write(f"Skipping {name}: {image} was built here, not in a registry\n")
    return [s for s in services if s not in local] or None


def _pull_retrying(writer, path, write, skip_local=False) -> int:
    services = _pull_services(path, write, skip_local)
    if services is None:
        return 0
    cmd = _compose_base(path) + ["pull"] + services
    env = dict(os.environ, COMPOSE_PARALLEL_LIMIT=_settings()["pull_parallel"])
    failed = throttled = 0
    while True:
        hits = []

        def watch(line):
            if THROTTLED_RE.search(line):
                hits.append(line)
            return line
        rc = run_command(writer, cmd, cwd=path, env=env, lines=watch)
        if rc == 0:
            return 0
        if hits:
            if throttled == len(THROTTLE_DELAYS):
                write(f"*** pull failed ({rc}): the registry is still throttling requests ***\n")
                return rc
            # A few random seconds, so systems on the same schedule don't all retry together
            delay = THROTTLE_DELAYS[throttled] + random.randrange(10)
            throttled += 1
            write(f"*** the registry is throttling requests; trying again in {delay} seconds "
                  f"(retry {throttled} of {len(THROTTLE_DELAYS)}) ***\n")
        else:
            failed += 1
            if failed == PULL_ATTEMPTS:
                return rc
            delay = PULL_RETRY_DELAY
            write(f"*** pull failed ({rc}); trying again in {delay} seconds "
                  f"(attempt {failed + 1} of {PULL_ATTEMPTS}) ***\n")
        time.sleep(delay)


def run_job(job, write):
    """Execute a compose_jobs row; used by 'run now' and by jobrunner.py from cron."""
    actions = [a.strip() for a in (job.get("action") or "").split(",") if a.strip() in JOB_ACTIONS]
    stacks = _job_stacks(job)
    writer = _Writer(write)
    write(f"Job '{job['name']}': {', '.join(actions) or 'no actions'} on {len(stacks)} stack(s)\n")
    failed = 0
    for row in stacks:
        write(f"\n=== {row['name']} ===\n")
        path = row["path"]
        if os.path.isdir(path) and not _fill_placeholders(path, write):
            failed += 1
            continue
        for action in [a for a in JOB_ACTIONS if a in actions and a != "prune"]:
            if action == "backup":
                rc = backup_stack(row, write)
            elif action == "pull":
                rc = _pull_retrying(writer, path, write, bool(job.get("skip_local")))
            elif action == "update":
                rc = _pull_retrying(writer, path, write, bool(job.get("skip_local")))
                if rc == 0:
                    # only recreate stacks that were running
                    if _running_services(path):
                        rc = run_command(writer, _compose_base(path) + ["up", "-d", "--remove-orphans"], cwd=path)
            elif action == "start":
                rc = run_command(writer, _compose_base(path) + ["up", "-d"], cwd=path)
            else:
                rc = run_command(writer, _compose_base(path) + list(_TASK_COMMANDS[action]), cwd=path)
            if rc != 0:
                failed += 1
                write(f"*** {action} failed for {row['name']} ***\n")
    if "prune" in actions:
        write("\n=== prune ===\n")
        if run_command(writer, ["docker", "image", "prune", "-f"]) != 0:
            failed += 1
    return 1 if failed else 0


def _job_values(d):
    actions = d.get("action")
    if isinstance(actions, list):
        actions = ",".join(a for a in actions if a in JOB_ACTIONS)
    return (d.get("name"), d.get("file_id") or None, actions or "",
            1 if d.get("enabled", True) else 0, (d.get("cron") or "").strip() or None,
            (d.get("filter") or "").strip() or None, d.get("email") or None,
            (d.get("exclude") or "").strip() or None, 1 if d.get("skip_local") else 0)


def _validate_job(d):
    if not d.get("name") or not d.get("action"):
        return _("name and at least one action required")
    if (d.get("cron") or "").strip() and not valid_cron(d["cron"]):
        return _("Invalid cron schedule")
    return None


@compose_bp.route("/api/jobs")
@login_required
def list_jobs():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT j.*, f.name as file_name FROM compose_jobs j "
            "LEFT JOIN compose_files f ON j.file_id = f.id ORDER BY j.name"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@compose_bp.route("/api/jobs", methods=["POST"])
@login_required
def create_job():
    d = request.json or {}
    err = _validate_job(d)
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "INSERT INTO compose_jobs (name, file_id, action, enabled, cron, filter, email, exclude, skip_local) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", _job_values(d))
    sync_cron()
    return jsonify({"ok": True})


@compose_bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
@login_required
def update_job(job_id):
    d = request.json or {}
    err = _validate_job(d)
    if err:
        return jsonify({"error": err}), 400
    with get_db() as conn:
        conn.execute(
            "UPDATE compose_jobs SET name=?, file_id=?, action=?, enabled=?, cron=?, filter=?, email=?, "
            "exclude=?, skip_local=? "
            "WHERE id=?", _job_values(d) + (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@compose_bp.route("/api/jobs/<int:job_id>", methods=["DELETE"])
@login_required
def delete_job(job_id):
    with get_db() as conn:
        conn.execute("DELETE FROM compose_jobs WHERE id = ?", (job_id,))
    sync_cron()
    return jsonify({"ok": True})


@compose_bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
@login_required
def run_job_now(job_id):
    with get_db() as conn:
        job = conn.execute("SELECT * FROM compose_jobs WHERE id = ?", (job_id,)).fetchone()
    if not job:
        return jsonify({"error": _("Job not found")}), 404
    job = dict(job)
    return task_response(start_task(f"Job {job['name']}", lambda t: run_job(job, t.write)))


# --- Dockerfiles ---

def _dockerfile_dir(row):
    return row.get("path") or os.path.join(_settings()["compose_dir"], "dockerfiles", row["name"])


def _with_disk_body(row):
    """An imported Dockerfile is read from its folder, so changes made there show up here."""
    row = dict(row)
    if row.get("path"):
        try:
            with open(os.path.join(row["path"], "Dockerfile")) as f:
                row["body"] = f.read()
        except OSError:
            pass
    return row


def _write_dockerfile(row):
    d = _dockerfile_dir(row)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "Dockerfile"), "w") as f:
        f.write(row.get("body") or "")
    for nkey, ckey in (("script_name", "script"), ("conf_name", "conf")):
        if row.get(nkey) and row.get(ckey) is not None:
            with open(_safe_name(d, row[nkey]), "w") as f:
                f.write(row[ckey])
            if nkey == "script_name":
                os.chmod(_safe_name(d, row[nkey]), 0o755)
    return d


@compose_bp.route("/api/dockerfiles")
@login_required
def list_dockerfiles():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM compose_dockerfiles ORDER BY name").fetchall()
    return jsonify([_with_disk_body(r) for r in rows])


def _dockerfile_values(d):
    return (d.get("name"), d.get("description"), d.get("body"), (d.get("script_name") or "").strip() or None,
            d.get("script"), (d.get("conf_name") or "").strip() or None, d.get("conf"))


@compose_bp.route("/api/dockerfiles", methods=["POST"])
@login_required
def create_dockerfile():
    d = request.json or {}
    if not re.match(r"^[a-z0-9][a-z0-9_.-]*$", d.get("name") or ""):
        return jsonify({"error": _("Name must be lowercase letters, digits, '.', '_' or '-'")}), 400
    try:
        with get_db() as conn:
            conn.execute("INSERT INTO compose_dockerfiles (name, description, body, script_name, script, "
                         "conf_name, conf) VALUES (?, ?, ?, ?, ?, ?, ?)", _dockerfile_values(d))
        _write_dockerfile(d)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@compose_bp.route("/api/dockerfiles/<int:df_id>", methods=["PUT"])
@login_required
def update_dockerfile(df_id):
    d = request.json or {}
    if not re.match(r"^[a-z0-9][a-z0-9_.-]*$", d.get("name") or ""):
        return jsonify({"error": _("Name must be lowercase letters, digits, '.', '_' or '-'")}), 400
    try:
        with get_db() as conn:
            row = conn.execute("SELECT path FROM compose_dockerfiles WHERE id = ?", (df_id,)).fetchone()
            if not row:
                return jsonify({"error": _("Not found")}), 404
            conn.execute("UPDATE compose_dockerfiles SET name=?, description=?, body=?, script_name=?, "
                         "script=?, conf_name=?, conf=? WHERE id=?", _dockerfile_values(d) + (df_id,))
        _write_dockerfile({**d, "path": row["path"]})
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@compose_bp.route("/api/dockerfiles/<int:df_id>", methods=["DELETE"])
@login_required
def delete_dockerfile(df_id):
    with get_db() as conn:
        row = conn.execute("SELECT name, path FROM compose_dockerfiles WHERE id = ?", (df_id,)).fetchone()
        conn.execute("DELETE FROM compose_dockerfiles WHERE id = ?", (df_id,))
    if row and request.args.get("purge") == "1":
        import shutil
        shutil.rmtree(_dockerfile_dir(dict(row)), ignore_errors=True)
    return jsonify({"ok": True})


def _find_dockerfile(path):
    # A stack's own Dockerfile is built by Compose (build:), so it isn't offered here.
    p = os.path.join(path, "Dockerfile")
    return p if os.path.isfile(p) and not _find_compose_file(path) else None


def _image_name(folder):
    return re.sub(r"[^a-z0-9_.-]", "-", os.path.basename(folder).lower()).lstrip("._-") or "image"


@compose_bp.route("/api/dockerfiles/import-scan", methods=["POST"])
@login_required
def dockerfile_import_scan():
    base = ((request.json or {}).get("path") or _settings()["compose_dir"]).strip()
    if not os.path.isdir(base):
        return jsonify({"error": _("%(path)s is not a directory", path=base)}), 400
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT name, path FROM compose_dockerfiles")]
    known_paths = {os.path.realpath(_dockerfile_dir(r)) for r in rows}
    known_names = {r["name"] for r in rows}
    return jsonify([{
        "path": d,
        "name": _image_name(d),
        "file": "Dockerfile",
        "registered": os.path.realpath(d) in known_paths,
        "name_taken": _image_name(d) in known_names,
    } for d, _f in _scan_folders(base, _find_dockerfile)])


@compose_bp.route("/api/dockerfiles/import", methods=["POST"])
@login_required
def dockerfile_import():
    d = request.json or {}
    added, errors = [], []
    for it in d.get("items") or []:
        try:
            name, path = (it.get("name") or "").strip(), os.path.realpath(it.get("path") or "")
            if not re.match(r"^[a-z0-9][a-z0-9_.-]*$", name):
                raise ValueError(_("name must be lowercase letters, digits, '.', '_' or '-'"))
            if not _find_dockerfile(path):
                raise ValueError(_("no Dockerfile found"))
            with get_db() as conn:
                if conn.execute("SELECT 1 FROM compose_dockerfiles WHERE name = ?", (name,)).fetchone():
                    raise ValueError(_("a Dockerfile with that name already exists"))
            with open(os.path.join(path, "Dockerfile")) as f:
                body = f.read()
            if d.get("copy"):
                # Copied to where new Dockerfiles live, so it is then like one made here.
                path = _copy_in(path, _dockerfile_dir({"name": name}))
                path = None if path == os.path.realpath(_dockerfile_dir({"name": name})) else path
            with get_db() as conn:
                conn.execute("INSERT INTO compose_dockerfiles (name, description, body, path) VALUES (?, ?, ?, ?)",
                             (name, it.get("description"), body, path))
            added.append(name)
        except Exception as e:
            errors.append(f"{it.get('name')}: {e}")
    return jsonify({"ok": not errors, "added": added, "stderr": "\n".join(errors)})


@compose_bp.route("/api/dockerfiles/<int:df_id>/build", methods=["POST"])
@login_required
def build_dockerfile(df_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM compose_dockerfiles WHERE id = ?", (df_id,)).fetchone()
    if not row:
        return jsonify({"error": _("Not found")}), 404
    row = dict(row)
    d = request.json or {}
    tag = (d.get("tag") or f"{row['name']}:latest").strip()
    ctx = _write_dockerfile(row)
    cmd = ["docker", "build", "--pull", "-t", tag] + (["--no-cache"] if d.get("nocache") else []) + [ctx]
    return task_response(start_task(f"Build {tag}", lambda t: run_command(t, cmd, cwd=ctx)))


# --- Containers ---

@compose_bp.route("/api/containers")
@login_required
def get_containers():
    try:
        rows = _docker_jsonl(["container", "ls", "--all"])
        result = [
            {
                "id": d.get("ID", ""),
                "name": d.get("Names", ""),
                "image": d.get("Image", ""),
                "state": d.get("State", ""),
                "status": d.get("Status", ""),
                "ports": d.get("Ports", ""),
                "running_for": d.get("RunningFor", ""),
                "project": next((l.split("=", 1)[1] for l in d.get("Labels", "").split(",")
                                 if l.startswith("com.docker.compose.project=")), ""),
            }
            for d in rows
        ]
        return jsonify(result)
    except Exception as e:
        logger.error("get_containers error: %s", e)
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/containers/<container_id>/command", methods=["POST"])
@login_required
def container_command(container_id):
    cmd = (request.json or {}).get("command")
    valid = {
        "start":   ["start", container_id],
        "stop":    ["stop", container_id],
        "restart": ["restart", container_id],
        "pause":   ["pause", container_id],
        "unpause": ["unpause", container_id],
        "kill":    ["kill", container_id],
        "remove":  ["rm", "-f", container_id],
        "logs":    ["logs", "--tail=300", "--timestamps", container_id],
        "inspect": ["inspect", container_id],
        "top":     ["top", container_id],
    }
    if cmd not in valid:
        return jsonify({"error": _("Unknown command: %(name)s", name=cmd)}), 400
    out, err, rc = _docker(valid[cmd], timeout=60)
    # docker logs writes the container's stderr stream to our stderr
    if cmd == "logs":
        out, err = (out + "\n" + err).strip(), ""
    return _result(out, err, rc)


# --- Images ---

def _image_projects():
    """Image ID => compose projects of the containers using it (an empty set
    for containers outside any project). Matched by ID, so an image a
    container still uses after its tag moved on counts as in use."""
    ids, err, rc = _docker(["container", "ls", "--all", "--quiet", "--no-trunc"])
    if rc != 0:
        raise RuntimeError(err or "docker command failed")
    used = {}
    if not ids:
        return used
    out, err, rc = _docker(["container", "inspect", "--format",
                            '{{.Image}} {{index .Config.Labels "com.docker.compose.project"}}']
                           + ids.split(), timeout=60)
    # a container removed in between fails the call but the rest still print
    for line in out.splitlines():
        image, _x, project = line.strip().partition(" ")
        if image:
            projects = used.setdefault(image.removeprefix("sha256:"), set())
            if project.strip():
                projects.add(project.strip())
    return used


@compose_bp.route("/api/images")
@login_required
def get_images():
    try:
        rows = _docker_jsonl(["image", "ls", "--all"])
        used = _image_projects()
        result = []
        for d in rows:
            # image ls shows IDs cut short; containers name the full one
            short = d.get("ID", "").removeprefix("sha256:")
            projects = next((p for full, p in used.items() if short and full.startswith(short)), None)
            result.append({
                "id": d.get("ID", ""),
                "repository": d.get("Repository", ""),
                "tag": d.get("Tag", ""),
                "size": d.get("Size", ""),
                "created": d.get("CreatedSince", ""),
                "in_use": projects is not None,
                "projects": sorted(projects or (), key=str.casefold),
            })
        return jsonify(result)
    except Exception as e:
        logger.error("get_images error: %s", e)
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/images/updates")
@login_required
def image_updates():
    """Whether each image has a newer version at its registry; fresh=1 asks
    again instead of using answers from the last few minutes."""
    try:
        images = imageupdates.local_images().values()
        return jsonify(imageupdates.statuses(images, fresh=request.args.get("fresh") == "1"))
    except Exception as e:
        logger.error("image_updates error: %s", e)
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/images/<image_id>", methods=["DELETE"])
@login_required
def delete_image(image_id):
    args = ["image", "rm"] + (["-f"] if request.args.get("force") == "1" else []) + [image_id]
    return _result(*_docker(args))


@compose_bp.route("/api/images/pull", methods=["POST"])
@login_required
def pull_image():
    image = ((request.json or {}).get("image") or "").strip()
    if not image:
        return jsonify({"error": _("image required")}), 400
    if not dockerpull.IMAGE_RE.match(image):
        return jsonify({"error": _("Not an image name: %(name)s", name=image)}), 400
    return task_response(start_task(f"Pull {image}", lambda t: dockerpull.pull(t, image)))


@compose_bp.route("/api/images/push", methods=["POST"])
@login_required
def push_image():
    image = ((request.json or {}).get("image") or "").strip()
    if not image:
        return jsonify({"error": _("image required")}), 400
    return task_response(start_task(f"Push {image}", lambda t: run_command(t, ["docker", "push", image])))


@compose_bp.route("/api/images/<image_id>/inspect")
@login_required
def inspect_image(image_id):
    return _result(*_docker(["image", "inspect", image_id]))


@compose_bp.route("/api/images/<image_id>/tag", methods=["POST"])
@login_required
def tag_image(image_id):
    target = ((request.json or {}).get("target") or "").strip()
    if not target:
        return jsonify({"error": _("target required")}), 400
    return _result(*_docker(["tag", image_id, target]))


# --- Networks ---

@compose_bp.route("/api/networks")
@login_required
def get_networks():
    try:
        rows = _docker_jsonl(["network", "ls"])
        ids = [d.get("ID") for d in rows]
        details = {}
        if ids:
            out, _x, rc = _docker(["network", "inspect"] + ids)
            if rc == 0:
                for n in json.loads(out):
                    cfg = (n.get("IPAM") or {}).get("Config") or []
                    details[n["Id"][:12]] = {
                        "subnet": ", ".join(c.get("Subnet", "") for c in cfg if c.get("Subnet")),
                        "gateway": ", ".join(c.get("Gateway", "") for c in cfg if c.get("Gateway")),
                        "containers": sorted(c.get("Name", "") for c in (n.get("Containers") or {}).values()),
                        "parent": (n.get("Options") or {}).get("parent", ""),
                        "internal": n.get("Internal", False),
                    }
        result = [
            {
                "id": d.get("ID", ""),
                "name": d.get("Name", ""),
                "driver": d.get("Driver", ""),
                "scope": d.get("Scope", ""),
                **details.get(d.get("ID", "")[:12], {}),
            }
            for d in rows
        ]
        return jsonify(result)
    except Exception as e:
        logger.error("get_networks error: %s", e)
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/networks", methods=["POST"])
@login_required
def create_network():
    d = request.json or {}
    name = (d.get("name") or "").strip()
    driver = d.get("driver", "bridge")
    if not name:
        return jsonify({"error": _("name required")}), 400
    args = ["network", "create", "--driver", driver]
    if d.get("internal") and driver in ("bridge", "overlay"):
        args.append("--internal")
    if driver in ("macvlan", "ipvlan") and d.get("parent"):
        args += ["--opt", f"parent={d['parent']}"]
    if driver in ("macvlan", "ipvlan") and d.get("mode"):
        args += ["--opt", f"{driver}_mode={d['mode']}"]
    if d.get("ipv6"):
        args.append("--ipv6")
    for key, flag in (("subnet", "--subnet"), ("gateway", "--gateway"), ("subnet6", "--subnet"),
                      ("gateway6", "--gateway"), ("iprange", "--ip-range")):
        if (d.get(key) or "").strip():
            args.append(f"{flag}={d[key].strip()}")
    for aux in [a.strip() for a in (d.get("aux") or "").split(",") if a.strip()]:
        args.append(f"--aux-address={aux}")
    args.append(name)
    return _result(*_docker(args))


@compose_bp.route("/api/networks/<network_id>", methods=["DELETE"])
@login_required
def delete_network(network_id):
    out, err, rc = _docker(["network", "rm", network_id])
    return jsonify({"ok": rc == 0, "stderr": err})


@compose_bp.route("/api/networks/<network_id>/inspect")
@login_required
def inspect_network(network_id):
    return _result(*_docker(["network", "inspect", network_id]))


@compose_bp.route("/api/networks/<network_id>/connect", methods=["POST"])
@login_required
def network_connect(network_id):
    d = request.json or {}
    container = (d.get("container") or "").strip()
    if not container:
        return jsonify({"error": _("container required")}), 400
    if d.get("disconnect"):
        return _result(*_docker(["network", "disconnect", network_id, container]))
    args = ["network", "connect"] + ([f"--ip={d['ip']}"] if d.get("ip") else []) + [network_id, container]
    return _result(*_docker(args))


@compose_bp.route("/api/host/nics")
@login_required
def host_nics():
    try:
        out = subprocess.run(["ip", "-j", "link", "show"], capture_output=True, text=True).stdout
        skip = re.compile(r"^(lo|veth|docker|br-|virbr|vnet|tap)")
        return jsonify(sorted(l["ifname"] for l in json.loads(out or "[]") if not skip.match(l["ifname"])))
    except Exception:
        return jsonify([])


# --- Volumes ---

@compose_bp.route("/api/volumes")
@login_required
def get_volumes():
    try:
        rows = _docker_jsonl(["volume", "ls"])
        in_use = set()
        for c in _docker_jsonl(["container", "ls", "--all"]):
            for m in (c.get("Mounts") or "").split(","):
                if m:
                    in_use.add(m)
        result = [
            {
                "name": d.get("Name", ""),
                "driver": d.get("Driver", ""),
                "mountpoint": d.get("Mountpoint", ""),
                "in_use": d.get("Name", "") in in_use or d.get("Name", "")[:15] in in_use,
            }
            for d in rows
        ]
        return jsonify(result)
    except Exception as e:
        logger.error("get_volumes error: %s", e)
        return jsonify({"error": str(e)}), 500


@compose_bp.route("/api/volumes", methods=["POST"])
@login_required
def create_volume():
    d = request.json or {}
    name = (d.get("name") or "").strip()
    if not name:
        return jsonify({"error": _("name required")}), 400
    args = ["volume", "create", "--driver", d.get("driver") or "local"]
    for opt in [o.strip() for o in (d.get("opts") or "").split(",") if o.strip()]:
        args += ["--opt", opt]
    if d.get("bind"):
        # local volume backed by a host directory
        os.makedirs(d["bind"], exist_ok=True)
        args += ["--opt", "type=none", "--opt", "o=bind", "--opt", f"device={d['bind']}"]
    args.append(name)
    return _result(*_docker(args))


@compose_bp.route("/api/volumes/<volume_name>", methods=["DELETE"])
@login_required
def delete_volume(volume_name):
    out, err, rc = _docker(["volume", "rm", volume_name])
    return jsonify({"ok": rc == 0, "stderr": err})


@compose_bp.route("/api/volumes/<volume_name>/inspect")
@login_required
def inspect_volume(volume_name):
    return _result(*_docker(["volume", "inspect", volume_name]))


# --- Registries ---

def _docker_config():
    path = os.path.join(os.path.expanduser("~"), ".docker", "config.json")
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {}


# How each saved login did when last checked. Not under "compose.", whose keys
# are the settings the page edits.
REGISTRY_STATUS_KEY = "compose_registry_status"


def _registry_key(server):
    """One name for a registry however it was entered: ghcr.io and
    https://ghcr.io/ are the same, and blank is Docker Hub."""
    host = re.sub(r"^https?://", "", server.strip(), flags=re.I).split("/")[0].lower()
    return "docker.io" if host in ("", "index.docker.io") else host


def _registry_status():
    try:
        status = json.loads(get_setting(REGISTRY_STATUS_KEY) or "{}")
    except ValueError:
        return {}
    return status if isinstance(status, dict) else {}


def _set_registry_status(server, ok):
    """Keep the result of a login check; None forgets the registry."""
    status = _registry_status()
    status.pop(_registry_key(server), None)
    if ok is not None:
        status[_registry_key(server)] = {"status": "ok" if ok else "failed", "checked": int(time.time())}
    set_setting(REGISTRY_STATUS_KEY, json.dumps(status))


@compose_bp.route("/api/registries")
@login_required
def list_registries():
    status = _registry_status()
    return jsonify([{"server": s, "status": "untested", "checked": None, **status.get(_registry_key(s), {})}
                    for s in sorted(_docker_config().get("auths") or {})])


@compose_bp.route("/api/registries/login", methods=["POST"])
@login_required
def registry_login():
    d = request.json or {}
    if not d.get("username") or not d.get("password"):
        return jsonify({"error": _("username and password required")}), 400
    args = ["login", "--username", d["username"], "--password-stdin"]
    if (d.get("server") or "").strip():
        args.append(d["server"].strip())
    out, err, rc = _docker(args, input=d["password"])
    if rc == 0:
        # A refused login leaves the one saved before as it was
        _set_registry_status(d.get("server") or "", True)
    return _result(out, err, rc)


@compose_bp.route("/api/registries/test", methods=["POST"])
@login_required
def registry_test():
    server = (request.json or {}).get("server")
    if server not in (_docker_config().get("auths") or {}):
        return jsonify({"error": _("Not logged in to this registry")}), 404
    # Without a username docker login checks the saved login. If that's refused
    # it asks for a new one, which fails without a terminal, or waits for a
    # browser until the timeout.
    out, err, rc = _docker(["login", server], input="")
    _set_registry_status(server, rc == 0)
    return _result(out, err, rc)


@compose_bp.route("/api/registries/logout", methods=["POST"])
@login_required
def registry_logout():
    server = ((request.json or {}).get("server") or "").strip()
    out, err, rc = _docker(["logout"] + ([server] if server else []))
    if rc == 0:
        _set_registry_status(server, None)
    return _result(out, err, rc)


# --- Ports ---

def _parse_port(entry):
    """(host_port_or_range, container_port, protocol, host_ip) from a compose ports entry."""
    if isinstance(entry, dict):
        return (str(entry.get("published", "")), str(entry.get("target", "")),
                entry.get("protocol", "tcp"), entry.get("host_ip", ""))
    s = str(entry)
    proto = "tcp"
    if "/" in s:
        s, proto = s.rsplit("/", 1)
    parts = s.rsplit(":", 2) if not s.startswith("[") else re.split(r"(?<=\]):", s)
    if len(parts) == 1:
        return ("", parts[0], proto, "")
    if len(parts) == 2:
        return (parts[0], parts[1], proto, "")
    return (parts[1], parts[2], proto, parts[0])


def _used_host_ports():
    """[(port, info)] for every published host port in registered stacks."""
    used = []
    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT name, path FROM compose_files")]
    for row in rows:
        f = _find_compose_file(row["path"]) if os.path.isdir(row["path"]) else None
        if not f:
            continue
        # Prefer the resolved config so ${VAR} ports are expanded; fall back to the raw file
        out, _x, rc = _compose_cmd(row["path"], "config", "--format", "json", timeout=30)
        try:
            doc = json.loads(out) if rc == 0 else (yaml.safe_load(open(f)) or {})
        except Exception as e:
            logger.warning("Ports of stack %s left out, its file can't be read: %s", row["name"], e)
            continue
        for service, cfg in (doc.get("services") or {}).items():
            for entry in (cfg or {}).get("ports") or []:
                hp, cp, proto, ip = _parse_port(entry)
                rng = re.match(r"^(\d+)-(\d+)$", hp)
                ports = range(int(rng.group(1)), int(rng.group(2)) + 1) if rng else \
                    ([int(hp)] if hp.isdigit() else [])
                for p in ports:
                    used.append((p, {"stack": row["name"], "service": service, "host_port": hp,
                                     "container_port": cp, "protocol": proto, "host_ip": ip}))
    return used


@compose_bp.route("/api/ports")
@login_required
def used_ports():
    seen, result = set(), []
    for _x, info in _used_host_ports():
        key = (info["stack"], info["service"], info["host_port"], info["container_port"], info["protocol"])
        if key not in seen:
            seen.add(key)
            result.append(info)
    counts = {}
    for p, info in _used_host_ports():
        counts.setdefault((p, info["protocol"]), set()).add(info["stack"] + "/" + info["service"])
    for info in result:
        hp = info["host_port"]
        info["conflict"] = hp.isdigit() and len(counts.get((int(hp), info["protocol"]), ())) > 1
    return jsonify(sorted(result, key=lambda i: (int(i["host_port"].split("-")[0]) if i["host_port"].split("-")[0].isdigit() else 0)))


@compose_bp.route("/api/ports/free")
@login_required
def free_ports():
    start = max(1, min(65535, request.args.get("start", 8000, type=int)))
    used = {p for p, _x in _used_host_ports()}
    try:
        out = subprocess.run(["ss", "-Htln"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            m = re.search(r":(\d+)\s", line.split()[3] + " ") if len(line.split()) > 3 else None
            if m:
                used.add(int(m.group(1)))
    except Exception:
        pass
    free, p = [], start
    while len(free) < 20 and p <= 65535:
        if p not in used:
            free.append(p)
        p += 1
    return jsonify(free)


# --- Stats ---

@compose_bp.route("/api/stats")
@login_required
def get_stats():
    try:
        rows = _docker_jsonl(["stats", "--no-stream"], timeout=20)
        result = [
            {
                "id": d.get("ID", ""),
                "name": d.get("Name", ""),
                "cpu": d.get("CPUPerc", ""),
                "mem_usage": d.get("MemUsage", ""),
                "mem_pct": d.get("MemPerc", ""),
                "net_io": d.get("NetIO", ""),
                "block_io": d.get("BlockIO", ""),
                "pids": d.get("PIDs", ""),
            }
            for d in rows
        ]
        return jsonify(result)
    except Exception as e:
        logger.error("get_stats error: %s", e)
        return jsonify({"error": str(e)}), 500


# --- Prune ---

@compose_bp.route("/api/prune", methods=["POST"])
@login_required
def prune():
    target = (request.json or {}).get("target")
    cmds = {
        "images":      ["image", "prune", "--force"],
        "images_all":  ["image", "prune", "--all", "--force"],
        "containers":  ["container", "prune", "--force"],
        "volumes":     ["volume", "prune", "--force"],
        "networks":    ["network", "prune", "--force"],
        "builder":     ["builder", "prune", "--force"],
        "system":      ["system", "prune", "--force"],
    }
    if target not in cmds:
        return jsonify({"error": _("Unknown prune target: %(name)s", name=target)}), 400
    out, err, rc = _docker(cmds[target], timeout=600)
    return _result(out, err, rc)

# --- Configuration restore (restore.py) ---

def restore_apply(write) -> int:
    _write_global_env()
    rc = write_docker_settings(WriteTask(write))
    # Stacks marked enabled come back up; the rest stay stopped
    with get_db() as conn:
        stacks = [dict(r) for r in conn.execute("SELECT * FROM compose_files WHERE enabled = 1 ORDER BY name")]
    for row in stacks:
        if not _find_compose_file(row["path"]):
            write(f"Stack {row['name']}: no compose file in {row['path']}, not started\n")
            continue
        write(f"Stack {row['name']}:\n")
        rc = run_command(_Writer(write), _compose_base(row["path"]) + ["up", "-d"], cwd=row["path"]) or rc
    return rc


register_apply("compose", restore_apply, "services", feature='docker')

# Folders this section uses (svc.path_users)
svc.register_paths("Compose", "/compose/", svc.paths_query("SELECT 'stack ' || name, path FROM compose_files"))
svc.register_paths("Compose", "/compose/", svc.paths_setting(_settings, {
    "compose_dir": "stacks folder", "data_dir": "data folder", "backup_dir": "backup folder",
    "docker_storage": "Docker storage", "containerd_storage": "containerd storage"}, "compose."))
# Variables holding just a folder, as most do (/srv/disk1/media)
svc.register_paths("Compose", "/compose/", svc.paths_query(
    "SELECT 'global variable ' || name, value FROM compose_env_vars WHERE scope = 'global' AND value LIKE '/%'"))


def _mentions(folder):
    """Compose and .env files of stacks that name folder: people write
    those, so a move lists them rather than rewriting them."""
    with get_db() as conn:
        stacks = [dict(r) for r in conn.execute("SELECT name, path FROM compose_files ORDER BY name")]
    pattern, out = svc.mentions_re(folder), []
    for row in stacks:
        path = row["path"] or ""
        if not os.path.isdir(path):
            continue
        files = [f for f in [_find_compose_file(path)] if f]
        files += [os.path.join(path, n) for n in sorted(os.listdir(path)) if n.endswith(".env")]
        for f in files:
            try:
                with open(f, errors="replace") as fh:
                    if pattern.search(fh.read()):
                        out.append((f"stack {row['name']}", f))
            except OSError:
                continue
    return out


svc.register_mentions("Compose", "/compose/", _mentions)
