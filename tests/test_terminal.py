# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Terminal: shells kept on the server outlive the page's connection and are
reattached with what they printed meanwhile; consoles in a dialog end with it;
one login can't reach another's. A plain sh stands in for the login shell."""

import os
import re
import shutil
import signal
import threading
import time
import unittest
from unittest import mock

import support  # noqa: F401 (first)
from flask_socketio import SocketIO

from modules import terminal

NS = "/terminal"


def wait_for(test, fn, what, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return
        time.sleep(0.05)
    test.fail(what)


class TerminalSessions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = support.make_app((terminal.terminal_bp, "/terminal"))
        cls.socketio = SocketIO(cls.app, async_mode="threading", manage_session=False)
        with mock.patch.object(terminal.threading, "Thread"):  # no reaper thread
            terminal.register_socket_handlers(cls.socketio)
        for p in (mock.patch.object(terminal, "is_admin", return_value=True),
                  mock.patch.object(terminal, "session_ok", return_value=True),
                  mock.patch.object(terminal, "_spawn_shell",
                                    lambda c, t, u: terminal._do_fork(["/bin/sh", "-i"]))):
            p.start()

    @classmethod
    def tearDownClass(cls):
        mock.patch.stopall()
        for s in list(terminal.sessions.values()):
            terminal._end(s)

    def http(self, login="login-a"):
        c = support.client(self.app)
        with c.session_transaction() as s:
            s["sid"] = login
        return c

    def sock(self, http):
        return self.socketio.test_client(self.app, namespace=NS, flask_test_client=http)

    def received(self, sock, name):
        return [a[0] for m in sock.get_received(NS) if m["name"] == name for a in [m["args"]]]

    def output(self, sock, seen):
        for m in sock.get_received(NS):
            if m["name"] == "output":
                seen.append(m["args"][0]["data"])
        return "".join(seen)

    def start(self, sock, keep):
        sock.emit("start_terminal", {"container": "host", "type": "host", "keep": keep,
                                     "rows": 24, "cols": 80}, namespace=NS)
        info = self.received(sock, "session")
        self.assertEqual(len(info), 1, "the new session's id comes back")
        return info[0]["id"]

    def test_kept_shell_survives_leaving_and_replays(self):
        h = self.http()
        s1 = self.sock(h)
        sid = self.start(s1, keep=True)
        s1.emit("terminal_input", {"data": "echo marker-$((40+2))\n"}, namespace=NS)
        seen = []
        wait_for(self, lambda: "marker-42" in self.output(s1, seen), "the shell answers")
        s1.disconnect(namespace=NS)

        time.sleep(0.3)
        self.assertIn(sid, terminal.sessions, "leaving the page only detaches")
        listed = h.get("/terminal/api/sessions").get_json()
        self.assertEqual([s["id"] for s in listed], [sid])
        self.assertEqual(listed[0]["viewers"], 0)

        s2 = self.sock(h)
        s2.emit("attach_terminal", {"id": sid, "rows": 30, "cols": 100}, namespace=NS)
        got = s2.get_received(NS)
        self.assertEqual([m["name"] for m in got][:2], ["session", "output"])
        self.assertIn("marker-42", got[1]["args"][0]["data"], "what was printed is replayed")
        s2.emit("terminal_input", {"data": "echo again-$((1+1))\n"}, namespace=NS)
        seen = []
        wait_for(self, lambda: "again-2" in self.output(s2, seen), "a reattached shell takes input")

        s2.emit("close_terminal", namespace=NS)
        wait_for(self, lambda: sid not in terminal.sessions, "closing ends the shell")

    def test_dialog_console_ends_with_its_connection(self):
        s = self.sock(self.http())
        sid = self.start(s, keep=False)
        self.assertEqual(self.http().get("/terminal/api/sessions").get_json(), [],
                         "a dialog's console isn't offered for reattaching")
        s.disconnect(namespace=NS)
        wait_for(self, lambda: sid not in terminal.sessions, "it ends when the dialog closes")

    def test_other_login_cant_attach_or_close(self):
        s = self.sock(self.http("login-a"))
        sid = self.start(s, keep=True)
        other = self.http("login-b")
        self.assertEqual(other.get("/terminal/api/sessions").get_json(), [])
        self.assertEqual(other.delete(f"/terminal/api/sessions/{sid}").status_code, 404)
        o = self.sock(other)
        o.emit("attach_terminal", {"id": sid}, namespace=NS)
        got = o.get_received(NS)
        self.assertEqual([m["name"] for m in got], ["terminal_exit"], "nothing of the shell is sent")
        self.assertIn(sid, terminal.sessions)

        self.assertEqual(self.http("login-a").delete(f"/terminal/api/sessions/{sid}").status_code, 200)
        wait_for(self, lambda: sid not in terminal.sessions, "its own login can close it")

    def test_taken_back_socket_starts_nothing(self):
        """The socket keeps the token it connected with; that it was revoked
        is asked again before a shell is started or attached."""
        s = self.sock(self.http())
        n = len(terminal.sessions)
        with mock.patch.object(terminal, "_still_allowed", return_value=False):
            s.emit("start_terminal", {"container": "host", "type": "host", "keep": True}, namespace=NS)
        self.assertFalse(s.is_connected(NS), "the socket is dropped")
        self.assertEqual(len(terminal.sessions), n, "no shell started")

    def test_shell_exit_is_reported(self):
        s = self.sock(self.http())
        sid = self.start(s, keep=True)
        s.emit("terminal_input", {"data": "exit\n"}, namespace=NS)
        exits = []
        wait_for(self, lambda: exits.extend(self.received(s, "terminal_exit")) or exits,
                 "the page hears the shell ended")
        self.assertNotIn(sid, terminal.sessions)

    def gone(self, pid):
        """Ended and waited for."""
        return not os.path.exists(f"/proc/{pid}")

    def test_big_paste_and_stuck_program(self):
        s = self.sock(self.http())
        sess = terminal.sessions[self.start(s, keep=True)]
        big = "a" * 200000
        s.emit("terminal_input", {"data": "stty -icanon -echo; head -c 200000 | wc -c\n"}, namespace=NS)
        time.sleep(0.5)  # until head reads, or the paste is taken as a command
        s.emit("terminal_input", {"data": big}, namespace=NS)
        seen = []
        wait_for(self, lambda: "200000\r\n" in self.output(s, seen), "a big paste arrives whole")

        s.emit("terminal_input", {"data": "sleep 60\n"}, namespace=NS)
        paste = threading.Thread(target=terminal._write, args=(sess, (big * 3).encode()), daemon=True)
        paste.start()
        time.sleep(0.5)
        self.assertTrue(paste.is_alive(), "nothing reads the paste")
        end = threading.Thread(target=terminal._end, args=(sess,), daemon=True)
        end.start()
        end.join(2)
        self.assertFalse(end.is_alive(), "closing doesn't wait for the paste")
        wait_for(self, lambda: self.gone(sess.pid), "the shell ended")
        paste.join(2)
        self.assertFalse(paste.is_alive(), "and the paste with it")

    def test_shell_ignoring_the_hangup_is_killed(self):
        s = self.sock(self.http())
        sess = terminal.sessions[self.start(s, keep=False)]
        s.emit("terminal_input", {"data": "trap '' HUP TERM; echo set-$((1+1))\n"}, namespace=NS)
        seen = []
        wait_for(self, lambda: "set-2" in self.output(s, seen), "the trap is set")
        with mock.patch.object(terminal, "HANGUP_GRACE", 0.5):
            s.disconnect(namespace=NS)
            wait_for(self, lambda: self.gone(sess.pid), "killed after the wait")

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_closing_saves_history(self):
        hist = os.path.join(support.scratch("terminal"), "history")
        env = {"PATH": os.environ["PATH"], "HISTFILE": hist, "HOME": "/", "TERM": "xterm"}
        with mock.patch.object(terminal, "_spawn_shell", lambda c, t, u: terminal._do_fork(
                [shutil.which("bash"), "--norc", "--noprofile", "-i"], env=env)):
            s = self.sock(self.http())
            sess = terminal.sessions[self.start(s, keep=True)]
        s.emit("terminal_input", {"data": "echo remember-$((1+1))\n"}, namespace=NS)
        seen = []
        wait_for(self, lambda: "remember-2" in self.output(s, seen), "the shell answers")
        s.emit("close_terminal", namespace=NS)
        wait_for(self, lambda: self.gone(sess.pid), "the shell ended")
        with open(hist) as f:
            self.assertIn("echo remember-", f.read())

    def test_page_gone_while_starting(self):
        """Its disconnect came before there was a shell to detach."""
        for keep in (False, True):
            s = self.sock(self.http())
            before = set(terminal.sessions)
            manager = self.socketio.server.manager
            real, gone = manager.is_connected, []

            def spawn(*_):
                gone.append(True)  # it leaves right here
                return terminal._do_fork(["/bin/sh", "-i"])
            with mock.patch.object(terminal, "_spawn_shell", spawn), \
                    mock.patch.object(manager, "is_connected", lambda *a: not gone and real(*a)):
                s.emit("start_terminal", {"container": "host", "type": "host", "keep": keep}, namespace=NS)
            self.assertTrue(gone, "a shell was started")
            new = [terminal.sessions[i] for i in set(terminal.sessions) - before]
            if keep:
                self.assertEqual(new[0].viewers, set())
                self.assertIsNotNone(new[0].detached_at, "left like any other, for the reaper")
                terminal._end(new[0])
            wait_for(self, lambda: not set(terminal.sessions) - before, "nothing is left running")

    def test_shell_inherits_nothing(self):
        leak = os.open("/dev/null", os.O_RDONLY)
        self.addCleanup(os.close, leak)
        os.set_inheritable(leak, True)  # as Werkzeug's listening socket is
        fd, pid = terminal._do_fork(["/bin/sh", "-c", "grep SigIgn /proc/self/status; echo ready; read x"])
        out = b""
        while b"ready" not in out:
            out += os.read(fd, 4096)
        fds = set(os.listdir(f"/proc/{pid}/fd"))
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(fd)
        out = out.decode()
        self.assertEqual(fds, {"0", "1", "2"})
        ignored = int(re.search(r"SigIgn:\s+([0-9a-f]+)", out)[1], 16)
        for sig in (signal.SIGPIPE, signal.SIGXFSZ):
            self.assertFalse(ignored & 1 << (sig - 1), f"{sig} is ignored")

    def test_address_is_logged(self):
        s = self.sock(self.http())
        with self.assertLogs(terminal.logger, "INFO") as logs:
            sid = self.start(s, keep=True)
        self.assertRegex("\n".join(logs.output), rf"Terminal {sid} opened: \S+ on host host from \S+")
        terminal._end(terminal.sessions[sid])

    def reap_once(self):
        with mock.patch.object(terminal.time, "sleep", side_effect=[None, StopIteration]):
            with self.assertRaises(StopIteration):
                terminal._reap()

    def test_detached_too_long_or_signed_out_is_reaped(self):
        from db import get_db
        with get_db() as conn:
            conn.execute("INSERT OR REPLACE INTO login_sessions (sid, username, created, last_seen) "
                         "VALUES ('login-c', 'admin', 0, ?)", (time.time(),))
        s = self.sock(self.http("login-c"))
        old = self.start(s, keep=True)
        s.disconnect(namespace=NS)
        s = self.sock(self.http("login-c"))
        watched = self.start(s, keep=True)
        time.sleep(0.2)
        terminal.sessions[old].detached_at = time.time() - 3601  # the default is an hour
        self.reap_once()
        wait_for(self, lambda: old not in terminal.sessions, "an hour detached ends it")
        self.assertIn(watched, terminal.sessions, "one being watched stays")

        with get_db() as conn:
            conn.execute("DELETE FROM login_sessions WHERE sid = 'login-c'")
        self.reap_once()
        wait_for(self, lambda: watched not in terminal.sessions, "signing out ends it")


class TerminalSettings(unittest.TestCase):
    def setUp(self):
        support.clear("settings")
        terminal._conf_cache = None
        self.c = support.client(support.make_app((terminal.terminal_bp, "/terminal")))

    def put(self, **kw):
        return self.c.put("/terminal/api/settings", json=kw)

    def test_defaults(self):
        s = self.c.get("/terminal/api/settings").get_json()
        self.assertEqual(s["settings"]["keep_minutes"], 60)
        self.assertEqual(s["settings"]["scrollback_kb"], 256)
        self.assertEqual(s["xterm"], {"fontFamily": "", "fontSize": 14, "scrollback": 1000,
                                      "cursorStyle": "block", "cursorBlink": True})

    def test_saved_and_used(self):
        r = self.put(keep_minutes=0, scrollback_kb=1024, max_sessions=3, font_family="DejaVu Sans Mono, monospace",
                     font_size=16, lines=5000, cursor_style="bar", cursor_blink=False)
        self.assertEqual(r.status_code, 200, r.get_json())
        c = terminal.conf()
        self.assertEqual((c["keep_minutes"], c["scrollback_kb"], c["max_sessions"]), (0, 1024, 3))
        self.assertEqual(r.get_json()["xterm"], {"fontFamily": "DejaVu Sans Mono, monospace", "fontSize": 16,
                                                 "scrollback": 5000, "cursorStyle": "bar", "cursorBlink": False})
        with mock.patch.object(terminal, "render_template", return_value="") as render, \
                mock.patch.object(terminal, "_get_all_containers", return_value=[]):
            self.c.get("/terminal/console?target=x&type=docker")
            self.c.get("/terminal/")
        for call in render.call_args_list:
            self.assertEqual(call.kwargs["xterm"]["fontSize"], 16, "consoles in dialogs get the look too")

    def test_refused(self):
        for bad in ({"keep_minutes": -1}, {"keep_minutes": 99999}, {"scrollback_kb": "lots"},
                    {"max_sessions": 0}, {"font_size": 100}, {"lines": 10}, {"cursor_style": "beam"},
                    {"font_family": "x</script><script>alert(1)"}, {"font_family": "a;b"}):
            with self.subTest(bad):
                self.assertEqual(self.put(**bad).status_code, 400)
        self.assertEqual(terminal.conf()["font_family"], "", "nothing was saved")

    def test_panel(self):
        app = support.make_app((terminal.terminal_bp, "/terminal"))

        def panel(sid="login-p"):
            terminal.conf()  # read once, at the first page after starting or saving
            with app.test_request_context("/"):
                from flask import session
                session["username"], session["sid"] = "admin", sid
                with mock.patch.object(terminal.svc, "get_settings",
                                       side_effect=AssertionError("no database on a page")):
                    return terminal._panel_context()["terminal_panel"]()

        self.assertIsNone(panel(), "off by default: nothing on the page")
        self.assertEqual(self.put(panel=True).status_code, 200)
        self.assertEqual(panel(), {"running": 0})
        mine = terminal.TermSession(-1, 0, "login-p", "host", "host", True)
        dialog = terminal.TermSession(-1, 0, "login-p", "x", "docker", False)
        theirs = terminal.TermSession(-1, 0, "login-q", "host", "host", True)
        with mock.patch.dict(terminal.sessions, {s.id: s for s in (mine, dialog, theirs)}):
            self.assertEqual(panel(), {"running": 1}, "this login's kept terminals only")

    def test_never_close_unwatched(self):
        self.put(keep_minutes=0)
        sess = terminal.TermSession(-1, 0, "user:admin", "host", "host", True)
        sess.detached_at = 1
        with mock.patch.dict(terminal.sessions, {sess.id: sess}), \
                mock.patch.object(terminal, "_end") as end, \
                mock.patch.object(terminal.time, "sleep", side_effect=[None, StopIteration]):
            with self.assertRaises(StopIteration):
                terminal._reap()
        end.assert_not_called()

    def test_no_longer_an_administrator_is_reaped(self):
        """An open socket isn't checked again, so the reaper ends the shell of
        someone taken out of the administrators' group."""
        sess = terminal.TermSession(-1, 0, "user:admin", "host", "host", True, "admin")
        admins = {"admin"}
        with mock.patch.dict(terminal.sessions, {sess.id: sess}), \
                mock.patch.object(terminal, "is_admin", side_effect=lambda u: u in admins), \
                mock.patch.object(terminal, "_end") as end:
            for _ in range(2):
                with mock.patch.object(terminal.time, "sleep", side_effect=[None, StopIteration]):
                    with self.assertRaises(StopIteration):
                        terminal._reap()
                if admins:
                    end.assert_not_called()
                    admins.clear()
        end.assert_called_once_with(sess)


class TakenBack(unittest.TestCase):
    """A token's or another system's shell belongs to that token or system,
    so revoking one ends its shells, and its open socket can't start more."""

    def setUp(self):
        from db import get_db
        support.clear("api_tokens", "system_peers")
        with get_db() as conn:
            self.token = conn.execute("INSERT INTO api_tokens (username, name, token_hash, scope, created) "
                                      "VALUES ('admin', 't', 'h', 'full', 0)").lastrowid
            self.peer = conn.execute("INSERT INTO system_peers (name, key) VALUES ('other', 'k')").lastrowid
        for p in (mock.patch.object(terminal, "is_admin", return_value=True),
                  mock.patch("auth.is_admin", return_value=True),
                  mock.patch("auth.token_owner_error", return_value=None)):
            p.start()
            self.addCleanup(p.stop)
        self.app = support.make_app((terminal.terminal_bp, "/terminal"))

    def test_owner(self):
        from auth import TOKEN_KEY
        from modules.systems import ENVIRON_KEY
        from flask import session
        cases = [({}, {"sid": "login-a"}, "login-a"),
                 ({TOKEN_KEY: {"id": 7}}, {}, "token:7"),
                 ({ENVIRON_KEY: {"peer": 3}}, {}, "peer:3:admin")]
        for environ, sess, want in cases:
            with self.app.test_request_context(environ_base=environ):
                session.update({"username": "admin", **sess})
                self.assertEqual(terminal._owner(), want)

    def test_still_allowed(self):
        from db import get_db
        token, peer = f"token:{self.token}", f"peer:{self.peer}:admin"
        self.assertTrue(terminal._still_allowed(token))
        self.assertTrue(terminal._still_allowed(peer))
        self.assertTrue(terminal._still_allowed("login-a"), "a login is checked by session_ok")
        with get_db() as conn:
            conn.execute("UPDATE api_tokens SET expires = 1")
        self.assertFalse(terminal._still_allowed(token), "expired")
        with get_db() as conn:
            conn.execute("DELETE FROM api_tokens")
            conn.execute("DELETE FROM system_peers")
        self.assertFalse(terminal._still_allowed(token), "revoked")
        self.assertFalse(terminal._still_allowed(peer), "the system was removed")

    def test_reaped(self):
        from db import get_db
        mine = terminal.TermSession(-1, 0, f"token:{self.token}", "host", "host", True, "admin")
        theirs = terminal.TermSession(-1, 0, f"peer:{self.peer}:admin", "host", "host", True, "admin")
        other = terminal.TermSession(-1, 0, "user:admin", "host", "host", True, "admin")
        with mock.patch.dict(terminal.sessions, {s.id: s for s in (mine, theirs, other)}), \
                mock.patch.object(terminal, "_end") as end:
            for _ in range(2):
                with mock.patch.object(terminal.time, "sleep", side_effect=[None, StopIteration]):
                    with self.assertRaises(StopIteration):
                        terminal._reap()
                if not end.called:
                    with get_db() as conn:
                        conn.execute("DELETE FROM api_tokens")
                        conn.execute("DELETE FROM system_peers")
        self.assertEqual({c.args[0] for c in end.call_args_list}, {mine, theirs})

    def test_end_owned(self):
        a = terminal.TermSession(-1, 0, "peer:3:admin", "host", "host", True)
        b = terminal.TermSession(-1, 0, "peer:31:admin", "host", "host", True)
        t = terminal.TermSession(-1, 0, "token:3", "host", "host", True)
        with mock.patch.dict(terminal.sessions, {s.id: s for s in (a, b, t)}), \
                mock.patch.object(terminal, "_end") as end:
            terminal.end_owned("peer:3")
            terminal.end_owned("token:3")
        self.assertEqual([c.args[0] for c in end.call_args_list], [a, t], "not system 31's")


if __name__ == "__main__":
    unittest.main()
