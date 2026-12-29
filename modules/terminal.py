#!/usr/bin/env python3
"""Terminal module: browser shell sessions over Socket.IO. Shells live in the
server, not in the page's connection, so the Terminal page can keep several
in tabs and get them back after going to other pages."""

import codecs
import os
import pty
import secrets
import select
import signal
import time
import fcntl
import struct
import termios
import subprocess
import threading
import shutil
import logging
import pwd
import re
from typing import Dict, Tuple

from flask import Blueprint, render_template, request, session, jsonify
from flask_socketio import disconnect, emit, join_room, leave_room

from auth import api_token, is_admin, login_required, session_ok, token_still_valid
from i18n import N_, gettext as _
from modules import svc

logger = logging.getLogger(__name__)
terminal_bp = Blueprint("terminal", __name__)

PREFIX = "terminal_"
DEFAULTS = {
    "keep_minutes": "60",     # how long a shell no page shows is kept; 0 = until sign-out
    "scrollback_kb": "256",   # output kept on the server and replayed on coming back
    "max_sessions": "20",     # per login
    "lines": "1000",          # lines the browser keeps to scroll back through
    "font_family": "",        # empty: the code font from Appearance
    "font_size": "14",
    "cursor_style": "block",
    "cursor_blink": "1",
    "panel": "0",             # the terminal panel at the bottom of every page
}
LIMITS = {  # setting -> (lowest, highest)
    "keep_minutes": (0, 10080),
    "scrollback_kb": (16, 8192),
    "max_sessions": (1, 50),
    "lines": (100, 100000),
    "font_size": (8, 32),
}
# Their names in the errors above
LIMIT_NAMES = {"keep_minutes": N_("Close unwatched terminals after (minutes)"),
               "scrollback_kb": N_("Output kept for when you come back (KB)"),
               "max_sessions": N_("Most terminals open at once"), "lines": N_("Lines to scroll back through"),
               "font_size": N_("Font size")}
CURSORS = ("block", "underline", "bar")
FONT_RE = re.compile(r"^[A-Za-z0-9 ,'\"._-]{0,200}$")
_conf_cache = None


def conf() -> dict:
    """The settings, numbers as ints. Kept in memory: the reader threads look
    at the scrollback size for every bit of output."""
    global _conf_cache
    if _conf_cache is None:
        c = svc.settings(PREFIX, DEFAULTS)
        out = {}
        for k, default in DEFAULTS.items():
            if k in LIMITS:
                lo, hi = LIMITS[k]
                try:
                    out[k] = min(max(int(c[k]), lo), hi)
                except (TypeError, ValueError):
                    out[k] = int(default)
            else:
                out[k] = c[k]
        out["cursor_blink"] = svc.flag(c["cursor_blink"])
        out["panel"] = svc.flag(c["panel"])
        if out["cursor_style"] not in CURSORS or not FONT_RE.match(out["font_family"] or ""):
            out["cursor_style"], out["font_family"] = DEFAULTS["cursor_style"], ""
        _conf_cache = out
    return _conf_cache


def xterm_options() -> dict:
    """What the browser's terminal is made with (static/js/terminal.js)."""
    c = conf()
    return {"fontFamily": c["font_family"], "fontSize": c["font_size"], "scrollback": c["lines"],
            "cursorStyle": c["cursor_style"], "cursorBlink": c["cursor_blink"]}


@terminal_bp.route("/")
@login_required
def index():
    containers = _get_all_containers()
    return render_template("terminal/index.html", containers=containers, xterm=xterm_options())


@terminal_bp.route("/api/settings")
@login_required
def get_settings():
    return jsonify({"settings": conf(), "xterm": xterm_options()})


@terminal_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    global _conf_cache
    data = request.get_json(silent=True) or {}
    v = {}
    for k, (lo, hi) in LIMITS.items():
        if k not in data:
            continue
        try:
            n = int(data[k])
        except (TypeError, ValueError):
            return jsonify({"error": _("“%(setting)s” must be a whole number", setting=_(LIMIT_NAMES[k]))}), 400
        if not lo <= n <= hi:
            return jsonify({"error": _("“%(setting)s” must be from %(low)s to %(high)s", setting=_(LIMIT_NAMES[k]),
                                       low=lo, high=hi)}), 400
        v[k] = str(n)
    if "font_family" in data:
        font = str(data["font_family"] or "").strip()
        if not FONT_RE.match(font):
            return jsonify({"error": _("Font names may use letters, digits, spaces, commas, quotes, dots and "
                                       "dashes only")}), 400
        v["font_family"] = font
    if "cursor_style" in data:
        if data["cursor_style"] not in CURSORS:
            return jsonify({"error": _("Cursor must be block, underline or bar")}), 400
        v["cursor_style"] = data["cursor_style"]
    for k in ("cursor_blink", "panel"):
        if k in data:
            v[k] = bool(data[k])
    svc.save_settings(PREFIX, v)
    _conf_cache = None
    return jsonify({"settings": conf(), "xterm": xterm_options()})


@terminal_bp.route("/console")
@login_required
def console():
    """Just the terminal, for a dialog on another page (Compose) or a tab of
    its own: /terminal/console?target=<name>&type=<type>."""
    target, ctype = request.args.get("target", ""), request.args.get("type", "docker")
    available = any(c["name"] == target and c["type"] == ctype for c in _get_all_containers())
    return render_template("terminal/console.html", target=target, ctype=ctype, available=available,
                           xterm=xterm_options())


@terminal_bp.route("/api/containers")
@login_required
def list_containers():
    return jsonify(_get_all_containers())


def _get_docker_containers():
    try:
        result = subprocess.run(
            ["docker", "container", "ls", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=10
        )
        return [{"name": n.strip(), "type": "docker"} for n in result.stdout.splitlines() if n.strip()]
    except Exception:
        return []


def _get_lxc_containers():
    if not shutil.which("virsh"):
        return []
    try:
        result = subprocess.run(
            ["virsh", "-c", "lxc:///", "list", "--state-running", "--name"],
            capture_output=True, text=True, timeout=10
        )
        return [{"name": n.strip(), "type": "lxc"} for n in result.stdout.splitlines() if n.strip()]
    except Exception:
        return []


def _get_kvm_vms():
    if not shutil.which("virsh"):
        return []
    from modules.kvm import serial_consoles
    return [{"name": n, "type": "kvm"} for n in serial_consoles()]


def _get_microvms():
    from modules.microvm import running_consoles
    return [{"name": n, "type": "microvm"} for n in running_consoles()]


def _get_all_containers():
    containers = [{"name": "host", "type": "host"}]
    containers.extend(_get_docker_containers())
    containers.extend(_get_lxc_containers())
    containers.extend(_get_kvm_vms())
    containers.extend(_get_microvms())
    return containers


# Shells kept on the Terminal page outlive the page: leaving it only detaches,
# and coming back reattaches and replays what was missed. One left with
# nobody watching ends after the keep_minutes setting, and every one ends
# when the login that opened it signs out. Consoles in a dialog end with it.


HANGUP_GRACE = 3  # seconds a shell gets to end by itself before it is killed


class TermSession:
    def __init__(self, master_fd, pid, owner, target, ctype, keep, user=""):
        self.id = secrets.token_hex(8)
        self.master_fd, self.pid = master_fd, pid
        self.owner, self.target, self.ctype, self.keep = owner, target, ctype, keep
        self.user = user  # checked by the reaper: a shell ends when its user stops being an administrator
        self.created = time.time()
        self.lock = threading.Lock()  # output order and closing the fd; only ever held for a moment
        self.write_lock = threading.Lock()  # input order; held while a program isn't reading
        self.buf = ""
        self.viewers = set()  # Socket.IO sids
        self.detached_at = None
        self.stop = threading.Event()  # being ended
        self.closed = False

    @property
    def ending(self):
        return self.stop.is_set()

    def info(self):
        return {"id": self.id, "target": self.target, "type": self.ctype,
                "created": int(self.created), "viewers": len(self.viewers)}


sessions: Dict[str, TermSession] = {}
attached: Dict[str, str] = {}  # Socket.IO sid -> session id
sessions_lock = threading.Lock()


def _owner():
    """Shells belong to a login, so signing out of one browser doesn't end
    another's. A token's belong to that token, and those opened from another
    system to that system and user, so taking either back finds and ends
    them (_still_allowed)."""
    sid = session.get("sid")
    if isinstance(sid, str):
        return sid
    from modules.systems import ENVIRON_KEY
    signed = request.environ.get(ENVIRON_KEY)
    if signed:
        return f"peer:{signed['peer']}:{session.get('username')}"
    token = api_token(request.environ)
    if token:
        return f"token:{token['id']}"
    return f"user:{session.get('username')}"


def _still_allowed(owner) -> bool:
    """Whether the token or other system that opened a shell may still. The
    socket keeps what was checked when it connected, so this asks again."""
    kind, _x, rest = owner.partition(":")
    if kind == "token":
        return token_still_valid(int(rest))
    if kind == "peer":
        from db import get_db
        with get_db() as conn:
            return conn.execute("SELECT 1 FROM system_peers WHERE id = ?",
                                (int(rest.split(":", 1)[0]),)).fetchone() is not None
    return True


def end_owned(owner):
    """End at once the shells of a token or system just taken back
    ("token:<id>", "peer:<id>"), not at the reaper's next pass."""
    with sessions_lock:
        theirs = [s for s in sessions.values() if s.owner == owner or s.owner.startswith(owner + ":")]
    for s in theirs:
        logger.info(f"Terminal {s.id} ({s.target}) ended: {owner.split(':')[0]} taken back")
        _end(s)


def _end(sess: TermSession):
    """Hang up, as closing a terminal window does: the shell saves its history
    and ends its background jobs. Its reader thread closes the pty and waits
    for the shell, so neither number can be reused while still in use here."""
    with sess.lock:
        if sess.ending:
            return
        sess.stop.set()
        try:
            os.killpg(sess.pid, signal.SIGHUP)
        except OSError:
            pass


def _wait_exit(pid):
    """Wait for a shell that was hung up on, and kill one that ignores it."""
    end = time.monotonic() + HANGUP_GRACE
    try:
        while time.monotonic() < end:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return
            time.sleep(0.05)
        os.killpg(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass


def _write(sess: TermSession, data: bytes):
    """Type into the shell. The pty takes only so much while the program in
    it isn't reading (a big paste), so this waits without holding what the
    output or closing the terminal need."""
    with sess.write_lock:
        while data and not sess.ending:
            with sess.lock:
                if sess.closed:
                    return
                try:
                    data = data[os.write(sess.master_fd, data):]
                    continue
                except BlockingIOError:
                    pass
                except OSError:
                    return
            sess.stop.wait(0.02)


@terminal_bp.route("/api/sessions")
@login_required
def list_sessions():
    owner = _owner()
    with sessions_lock:
        mine = [s for s in sessions.values() if s.owner == owner and s.keep and not s.ending]
    return jsonify([s.info() for s in sorted(mine, key=lambda s: s.created)])


@terminal_bp.route("/api/sessions/<sid>", methods=["DELETE"])
@login_required
def close_session(sid):
    """For a tab whose connection was lost: closing it still ends the shell."""
    with sessions_lock:
        sess = sessions.get(sid)
    if not sess or sess.owner != _owner():
        return jsonify({"error": _("That terminal has already ended")}), 404
    _end(sess)
    return jsonify({"ok": True})


@terminal_bp.app_context_processor
def _panel_context():
    """For base.html: whether to put the terminal panel on the page, and how
    many terminals it has. From memory only, so a page costs nothing more."""
    def terminal_panel():
        if not conf()["panel"]:
            return None
        owner = _owner()
        with sessions_lock:
            n = sum(1 for s in sessions.values() if s.owner == owner and s.keep and not s.ending)
        return {"running": n}
    return {"terminal_panel": terminal_panel}


def watched() -> bool:
    """Whether somebody has a terminal open now (modules/idlepower.py)."""
    with sessions_lock:
        return any(s.viewers and not s.ending for s in sessions.values())


def _reap():
    """End shells nobody has watched for keep_minutes, those of logins
    that were signed out or timed out, of tokens or other systems taken back
    or expired, and of users who are no longer administrators (an open
    socket isn't checked again)."""
    from db import get_db
    while True:
        time.sleep(60)
        try:
            with sessions_lock:
                all_ = list(sessions.values())
            logins = {s.owner for s in all_ if not s.owner.startswith(("user:", "token:", "peer:"))}
            revoked = {o for o in {s.owner for s in all_ if s.owner.startswith(("token:", "peer:"))}
                       if not _still_allowed(o)}
            gone = set()
            if logins:
                with get_db() as conn:
                    live = {r[0] for r in conn.execute(
                        f"SELECT sid FROM login_sessions WHERE sid IN ({','.join('?' * len(logins))})",
                        list(logins))}
                gone = logins - live
            now = time.time()
            keep = conf()["keep_minutes"] * 60
            for s in all_:
                why = ("signed out" if s.owner in gone else
                       "its token or system was taken back" if s.owner in revoked else
                       "no longer an administrator" if s.user and not is_admin(s.user) else
                       "left detached" if keep and s.detached_at and now - s.detached_at > keep else "")
                if why:
                    logger.info(f"Terminal {s.id} ({s.target}) ended: {why}")
                    _end(s)
        except Exception:
            logger.exception("Terminal reaper")


def register_socket_handlers(socketio):
    threading.Thread(target=_reap, daemon=True, name="terminal-reaper").start()

    def allowed():
        # Socket.IO skips before_request, so the checks for a login not
        # signed out and for administrators are here
        return session.get("username") and session_ok() and is_admin() and _still_allowed(_owner())

    @socketio.on("connect", namespace="/terminal")
    def on_connect():
        if not allowed():
            disconnect()
            return False
        logger.info(f"Terminal connect: {session.get('username')} from {request.remote_addr} sid={request.sid}")

    def _detach(sid):
        with sessions_lock:
            sess = sessions.get(attached.pop(sid, None) or "")
        if not sess:
            return
        leave_room(sess.id, sid=sid, namespace="/terminal")
        with sess.lock:
            sess.viewers.discard(sid)
            last = not sess.viewers
            if last:
                sess.detached_at = time.time()
        if last and not sess.keep:
            _end(sess)

    def _current():
        with sessions_lock:
            return sessions.get(attached.get(request.sid) or "")

    def _show(sess, sid, rows, cols):
        """Attach a socket: replay the scrollback, then follow the output.
        Under the session's lock, so nothing is missed or sent twice."""
        with sess.lock:
            if sess.closed:
                return False
            emit("session", sess.info())
            if sess.buf:
                emit("output", {"data": sess.buf})
            sess.viewers.add(sid)
            try:
                join_room(sess.id, sid=sid, namespace="/terminal")
            except (KeyError, ValueError):
                pass  # it left in the meantime, see below
            sess.detached_at = None
        with sessions_lock:
            attached[sid] = sess.id
        # A page closed while its shell was starting: its disconnect found
        # nothing to detach, and the shell would count as watched for good
        if not socketio.server.manager.is_connected(sid, "/terminal"):
            _detach(sid)
            return True
        _resize(sess, rows, cols, redraw=True)
        return True

    def _reader(sess):
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        poller = select.poll()
        poller.register(sess.master_fd, select.POLLIN)
        try:
            while not sess.ending:
                if not poller.poll(1000):
                    continue
                try:
                    output = os.read(sess.master_fd, 4096)
                except BlockingIOError:
                    continue
                except OSError:
                    break
                if not output:
                    break
                text = decoder.decode(output)
                if not text:
                    continue
                with sess.lock:
                    sess.buf += text
                    limit = conf()["scrollback_kb"] * 1024
                    if len(sess.buf) > limit:
                        cut = len(sess.buf) - limit
                        nl = sess.buf.find("\n", cut)
                        sess.buf = sess.buf[nl + 1 if 0 <= nl < cut + 4096 else cut:]
                    socketio.emit("output", {"data": text}, namespace="/terminal", to=sess.id)
        finally:
            with sess.lock:
                sess.stop.set()
                sess.closed = True
                try:
                    os.close(sess.master_fd)  # hangs up on whatever is in front, too
                except OSError:
                    pass
            with sessions_lock:
                sessions.pop(sess.id, None)
                for sid in [k for k, v in attached.items() if v == sess.id]:
                    attached.pop(sid, None)
            socketio.emit("terminal_exit", {"id": sess.id}, namespace="/terminal", to=sess.id)
            _wait_exit(sess.pid)
            logger.info(f"Terminal {sess.id} ({sess.target}) closed")

    @socketio.on("disconnect", namespace="/terminal")
    def on_disconnect(*_):
        _detach(request.sid)

    @socketio.on("start_terminal", namespace="/terminal")
    def on_start_terminal(data):
        if not allowed():
            disconnect()
            return
        data = data if isinstance(data, dict) else {}
        container = str(data.get("container", "host"))
        ctype = str(data.get("type", "host"))
        keep = bool(data.get("keep"))
        owner = _owner()
        sid = request.sid  # captured: the reader thread has no request context
        _detach(sid)  # one shell per connection
        most = conf()["max_sessions"]
        with sessions_lock:
            if sum(1 for s in sessions.values() if s.owner == owner) >= most:
                emit("output", {"data": f"\r\nToo many terminals open (at most {most}); "
                                        "close one first.\r\n"})
                return
        try:
            master_fd, pid = _spawn_shell(container, ctype, session["username"])
        except Exception as e:
            emit("output", {"data": f"\r\nError starting terminal: {e}\r\n"})
            return
        os.set_blocking(master_fd, False)  # for _write
        sess = TermSession(master_fd, pid, owner, container, ctype, keep, session["username"])
        with sessions_lock:
            sessions[sess.id] = sess
        threading.Thread(target=_reader, args=(sess,), daemon=True, name=f"terminal-{sess.id}").start()
        logger.info(f"Terminal {sess.id} opened: {session['username']} on {ctype} {container} "
                    f"from {request.remote_addr}")
        _show(sess, sid, data.get("rows"), data.get("cols"))

    @socketio.on("attach_terminal", namespace="/terminal")
    def on_attach(data):
        if not allowed():
            disconnect()
            return
        data = data if isinstance(data, dict) else {}
        sid = request.sid
        _detach(sid)
        with sessions_lock:
            sess = sessions.get(str(data.get("id", "")))
        if not sess or sess.owner != _owner() or not _show(sess, sid, data.get("rows"), data.get("cols")):
            emit("terminal_exit", {"id": data.get("id"), "gone": True})

    @socketio.on("terminal_input", namespace="/terminal")
    def on_input(data):
        sess = _current()
        if not sess or not isinstance(data, dict):
            return
        _write(sess, str(data.get("data", "")).encode(errors="replace"))

    @socketio.on("resize", namespace="/terminal")
    def on_resize(data):
        sess = _current()
        if sess and isinstance(data, dict):
            _resize(sess, data.get("rows"), data.get("cols"))

    @socketio.on("close_terminal", namespace="/terminal")
    def on_close():
        sess = _current()
        if sess:
            _end(sess)


def _resize(sess, rows, cols, redraw=False):
    """Set the pty's size. On reattaching, also tell the program in front to
    redraw (SIGWINCH), since a full-screen one like top doesn't replay well."""
    try:
        rows, cols = int(rows), int(cols)
    except (TypeError, ValueError):
        return
    if not (0 < rows < 1000 and 0 < cols < 1000):
        return
    with sess.lock:
        if sess.closed:
            return
        try:
            fcntl.ioctl(sess.master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            if redraw:
                os.killpg(os.tcgetpgrp(sess.master_fd), signal.SIGWINCH)
        except OSError:
            pass


def _spawn_shell(container: str, ctype: str, username: str) -> Tuple[int, int]:
    if ctype == "docker" or (ctype == "auto" and container != "host"):
        return _spawn_docker_shell(container)
    elif ctype == "lxc":
        return _spawn_lxc_shell(container)
    elif ctype == "kvm":
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.+-]*$", container):
            raise ValueError(f"not a VM name: {container}")
        # --force takes the console over from another session (an old tab, say)
        return _do_fork(["virsh", "-c", "qemu:///system", "console", "--force", container])
    elif ctype == "microvm":
        from modules.microvm import console_cmd
        return _do_fork(console_cmd(container))
    else:
        return _spawn_host_shell(username)


def _spawn_docker_shell(container: str) -> Tuple[int, int]:
    # A name starting with "-" would be read as an option
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", container):
        raise ValueError(f"not a container name: {container}")
    # bash when the image has it, else sh (many small images have no `which`)
    return _do_fork(["docker", "exec", "-it", "-e", "TERM=xterm-256color", container,
                     "sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi"])


def _spawn_lxc_shell(container: str) -> Tuple[int, int]:
    # A name starting with "-" would be read as an option
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.+-]*$", container):
        raise ValueError(f"not a container name: {container}")
    return _do_fork(["virsh", "-c", "lxc:///", "console", container])


def _spawn_host_shell(username: str) -> Tuple[int, int]:
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        raise ValueError(f"User {username} not found")

    shell = pw.pw_shell or "/bin/bash"
    home = pw.pw_dir if os.path.isdir(pw.pw_dir) else "/"
    env = {
        "HOME": pw.pw_dir,
        "PWD": home,
        "USER": username,
        "LOGNAME": username,
        "SHELL": shell,
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "TERM": "xterm-256color",
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    args = [shell, "--login", "-i"] if shell.endswith("bash") else [shell, "-i"]
    return _do_fork(args, user=pw, cwd=home, env=env)


def _clean_child():
    """What subprocess would do for a new program: keep it from inheriting
    the server's files (Werkzeug's listening socket is left open to children)
    and the signals Python ignores (`yes | head -1` would complain of a broken
    pipe)."""
    for name in ("SIGPIPE", "SIGXFSZ"):
        signal.signal(getattr(signal, name), signal.SIG_DFL)
    for fd in map(int, os.listdir("/proc/self/fd")):
        if fd > 2:
            try:
                os.set_inheritable(fd, False)
            except OSError:
                pass  # the one that listed the folder


def _do_fork(cmd, user=None, cwd=None, env=None) -> Tuple[int, int]:
    master_fd, slave_fd = pty.openpty()
    pid = os.fork()
    if pid == 0:
        # Child: never return into the server, even if setup fails
        try:
            os.close(master_fd)
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            os.dup2(slave_fd, 0)
            os.dup2(slave_fd, 1)
            os.dup2(slave_fd, 2)
            if slave_fd > 2:
                os.close(slave_fd)
            _clean_child()
            if user is not None:
                # Hand the tty to the user and drop root's supplementary groups
                if os.getuid() == 0:
                    os.chown(os.ttyname(0), user.pw_uid, user.pw_gid)
                    os.initgroups(user.pw_name, user.pw_gid)
                os.setgid(user.pw_gid)
                os.setuid(user.pw_uid)
            if cwd is not None:
                os.chdir(cwd)
            if env is not None:
                os.execve(cmd[0], cmd, env)
            else:
                os.execvp(cmd[0], cmd)
        except Exception as e:
            os.write(2, f"\r\nError starting shell: {e}\r\n".encode())
        os._exit(1)
    else:
        os.close(slave_fd)
        return master_fd, pid
