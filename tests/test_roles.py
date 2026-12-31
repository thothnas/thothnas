#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for roles (modules/roles.py, auth.check_access): every
blueprint is in the registry; view lets GET through, operate also the
@operate routes, manage everything; a grant is capped at the section's
grantable level on every request; @admin_required stays with administrators;
leaving a group ends a role's access at once; the administrators' group
can't get a role; @operate routes act on one thing named by its id. Groups
and passwords are faked. Runs without root:

    python3 tests/test_roles.py
"""

import glob
import os
import re
import unittest
from types import SimpleNamespace
from unittest import mock

import support

from flask import Blueprint, jsonify

import auth
from db import get_db
from modules import roles

CONFIG = SimpleNamespace(allowed_group="thothnas", user_logins=True, session_timeout=30, hmac_validity=60)
ADMINS = {"alice"}


def read(path) -> str:
    with open(path) as f:
        return f.read()


def blueprint_names() -> set:
    """The names of the blueprints app.py registers."""
    src = read(os.path.join(support.REPO, "app.py"))
    registered = set(re.findall(r"app\.register_blueprint\((\w+)", src))
    names = {}
    for f in glob.glob(os.path.join(support.REPO, "*.py")) + glob.glob(os.path.join(support.REPO, "modules", "*.py")):
        for var, name in re.findall(r'^(\w+)\s*=\s*(?:for_users\()?Blueprint\("([\w-]+)"', read(f), re.M):
            names[var] = name
    missing = registered - set(names)
    assert not missing, f"couldn't find these blueprints' names: {missing}"
    return {names[v] for v in registered}


def demo_blueprint():
    bp = Blueprint("demo", __name__)

    @bp.route("/api/state")
    @auth.login_required
    def state():
        return jsonify({"ok": True})

    @bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
    @auth.login_required
    @auth.operate
    def run(job_id):
        return jsonify({"ok": True})

    @bp.route("/api/jobs/<int:job_id>", methods=["PUT"])
    @auth.login_required
    def change(job_id):
        return jsonify({"ok": True})

    @bp.route("/api/secret", methods=["GET"])
    @auth.login_required
    @auth.admin_required
    def secret():
        return jsonify({"ok": True})
    return bp


class Registry(unittest.TestCase):
    def test_every_blueprint_listed(self):
        names = blueprint_names()
        self.assertEqual(sorted(names - set(roles.SECTIONS)), [],
                         "add these blueprints to roles.SECTIONS (grantable None until checked)")
        self.assertEqual(sorted(set(roles.SECTIONS) - names), [], "roles.SECTIONS lists blueprints that are gone")

    def test_grantable_values(self):
        operate_sections = set()
        for f in glob.glob(os.path.join(support.REPO, "modules", "*.py")):
            if "@operate" in read(f) or "job_routes(" in read(f):
                operate_sections.add(os.path.basename(f)[:-3])
        for section, (label, group, cap) in roles.SECTIONS.items():
            with self.subTest(section):
                self.assertIn(cap, (None, "view", "operate", "manage"))
                self.assertTrue(label and group)
                if cap == "operate":
                    self.assertIn(section, operate_sections, "operate is only grantable where there are @operate routes")
        for section in ("terminal", "db", "users", "scripts", "compose", "roles", "auth", "systems", "features",
                        "samba", "nfs", "network", "firewall", "kvm", "services", "luks"):
            self.assertIsNone(roles.grantable(section), f"{section} can change the whole system")
        for section in ("filesystems", "zfs", "btrfs", "bcachefs", "mdadm", "lvm", "mergerfs", "snapraid", "tempmon",
                        "borgbackup", "restic", "rsync", "rsnapshot", "cloudsync", "usbbackup", "sysbackup",
                        "notifications"):
            self.assertNotEqual(roles.grantable(section), "manage", f"changing {section} is root")
        self.assertEqual(roles.grantable("tempmon"), "view", "Temperatures' sensors are root shell scripts")

    def test_operate_routes_take_an_id(self):
        """Every @operate route is a POST on one thing an administrator made,
        named by an integer id in its URL, or takes no input at all (a
        section with one job, like System backup)."""
        found = 0
        for f in glob.glob(os.path.join(support.REPO, "modules", "*.py")) + [os.path.join(support.REPO, "tasks.py")]:
            src = read(f)
            for m in re.finditer(r"((?:@\w+\.route\([^\n]*\)\n)+)(?:@[\w.]+\n)*@operate\n(?:@[\w.]+\n)*"
                                 r"def \w+\([^)]*\):\n((?:    [^\n]*\n|\n)*)", src):
                found += 1
                with self.subTest(file=os.path.basename(f), routes=m.group(1)):
                    for route in m.group(1).strip().splitlines():
                        self.assertRegex(route, r'methods=\["POST"\]')
                        if "<int:" not in route:
                            self.assertNotIn("request.", m.group(2), "no id, so it may take no input")
        self.assertGreaterEqual(found, 9, "the backup sections' Run now, Dynamic DNS and iperf3")


class Backups(unittest.TestCase):
    """An operator on a real backup section: sees jobs without their scripts,
    runs them, can't change them; Borg's keys stay closed."""

    def setUp(self):
        from modules import borgbackup, rsnapshot
        self.borg, self.rsnap = borgbackup, rsnapshot
        support.clear("roles", "role_grants", "role_groups", "rsnapshot_jobs", "borg_repos", "borg_archives")
        patches = [
            mock.patch.object(auth, "get_config", return_value=CONFIG),
            mock.patch.object(roles, "get_config", return_value=CONFIG),
            mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
            mock.patch.object(roles, "user_groups", side_effect=lambda u: {"bob": ["bob", "ops"]}.get(u, [u])),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        support.installed(self)
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('ops')").lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, 'ops')", (rid,))
            for s in ("rsnapshot", "borgbackup"):
                conn.execute("INSERT INTO role_grants VALUES (?, ?, 'operate')", (rid, s))
            self.job = conn.execute("INSERT INTO rsnapshot_jobs (name, source, dest, daily, preexec) "
                                    "VALUES ('j', '/srv/a', '/srv/b', 7, 'curl -H \"token: s3cret\" x')").lastrowid
            repo = conn.execute("INSERT INTO borg_repos (name, path, passphrase) VALUES ('r', '/srv/r', 'pw')").lastrowid
            self.repo = repo
            conn.execute("INSERT INTO borg_archives (name, repo_id, paths, pre_script) VALUES ('a', ?, '/srv', 'echo s3cret')",
                         (repo,))
        self.app = support.make_app((rsnapshot.rsnapshot_bp, "/rsnapshot"), (borgbackup.borgbackup_bp, "/borgbackup"))
        self.app.before_request(auth.check_access)

    def test_operator(self):
        bob, alice = support.client(self.app, "bob"), support.client(self.app, "alice")
        with mock.patch.object(self.rsnap, "_snapshots", return_value=[]):
            mine = bob.get("/rsnapshot/api/state").get_json()["jobs"][0]
            admins = alice.get("/rsnapshot/api/state").get_json()["jobs"][0]
        self.assertEqual(mine["preexec"], roles.HIDDEN)
        self.assertIn("s3cret", admins["preexec"], "administrators see it all")
        with support.InlineTasks(self.rsnap), mock.patch.object(self.rsnap, "run_job", return_value=0) as run, \
                mock.patch.object(self.rsnap, "write_configs"):
            self.assertEqual(bob.post(f"/rsnapshot/api/jobs/{self.job}/run", json={"level": "daily"}).status_code, 200)
        self.assertEqual(run.call_args.args[1], "daily")
        self.assertEqual(bob.put(f"/rsnapshot/api/jobs/{self.job}", json={"name": "x"}).status_code, 403)
        self.assertEqual(bob.delete(f"/rsnapshot/api/jobs/{self.job}").status_code, 403)
        with mock.patch.object(self.borg, "_mounts", return_value=set()):
            st = bob.get("/borgbackup/api/state").get_json()
        self.assertEqual(st["jobs"][0]["pre_script"], roles.HIDDEN)
        self.assertNotIn("passphrase", st["repos"][0])
        for path in (f"/borgbackup/api/repos/{self.repo}/key", f"/borgbackup/api/repos/{self.repo}/envvars"):
            self.assertEqual(bob.get(path).status_code, 403, path)


class Storage(unittest.TestCase):
    """Storage for someone with a role: SnapRAID's sync script runs, its hooks
    and fix don't show or run; ZFS key locations and key lines stay hidden."""

    def setUp(self):
        from modules import snapraid, zfs
        self.snapraid, self.zfs = snapraid, zfs
        support.clear("roles", "role_grants", "role_groups", "snapraid_arrays")
        for p in (mock.patch.object(auth, "get_config", return_value=CONFIG),
                  mock.patch.object(roles, "get_config", return_value=CONFIG),
                  mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
                  mock.patch.object(roles, "user_groups", side_effect=lambda u: {"bob": ["bob", "ops"]}.get(u, [u]))):
            p.start()
            self.addCleanup(p.stop)
        support.installed(self)
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('ops')").lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, 'ops')", (rid,))
            conn.execute("INSERT INTO role_grants VALUES (?, 'snapraid', 'operate')", (rid,))
            self.array = conn.execute("INSERT INTO snapraid_arrays (name, aio) VALUES ('main', ?)",
                                      ('{"after_hook_cmd": "curl -H token:s3cret x"}',)).lastrowid
        self.app = support.make_app((snapraid.snapraid_bp, "/snapraid"))
        self.app.before_request(auth.check_access)

    def test_snapraid_operator(self):
        bob = support.client(self.app, "bob")
        with mock.patch.object(self.snapraid.subprocess, "run", return_value=mock.Mock(stdout="12.3")):
            st = bob.get("/snapraid/api/state").get_json()
        self.assertEqual(st["arrays"][0]["aio"]["after_hook_cmd"], roles.HIDDEN)
        with support.InlineTasks(self.snapraid), mock.patch.object(self.snapraid, "run_command", return_value=0) as run, \
                mock.patch.object(self.snapraid, "aio_cmd", return_value=["tn-snapraid-aio"]):
            self.assertEqual(bob.post(f"/snapraid/api/arrays/{self.array}/run").status_code, 200)
            self.assertEqual(run.call_args.args[1], ["tn-snapraid-aio"], "the sync script, not forced")
            for cmd in ("fix-silent", "undelete", "aio-force", "aio"):
                self.assertEqual(bob.post(f"/snapraid/api/arrays/{self.array}/command",
                                          json={"command": cmd}).status_code, 403, cmd)

    def test_zfs_keys_hidden(self):
        text = "pool/x  keylocation  https://keys.example/k?token=s3cret  local\npool/x  compression  lz4  local"
        history = "2026-11-01 zfs set keylocation=https://keys.example/k?token=s3cret pool/x\n2026-11-02 zpool scrub pool"
        with self.app.test_request_context(), mock.patch.object(self.zfs, "is_admin", return_value=False):
            self.assertEqual(self.zfs._no_keys(text), "pool/x  compression  lz4  local")
            self.assertNotIn("s3cret", self.zfs._no_keys(history))
            self.assertIn("zpool scrub", self.zfs._no_keys(history))
        with mock.patch.object(self.zfs, "is_admin", return_value=True):
            self.assertEqual(self.zfs._no_keys(text), text)


class Notifications(unittest.TestCase):
    """A role sees what was sent and the problems going on, not where
    messages go, what servers answered, or the messages' text."""

    def setUp(self):
        from modules import notifications, notify
        self.n, self.notify = notifications, notify
        support.clear("roles", "role_grants", "role_groups", "notify_channels", "notify_messages",
                      "notify_deliveries")
        for p in (mock.patch.object(auth, "get_config", return_value=CONFIG),
                  mock.patch.object(roles, "get_config", return_value=CONFIG),
                  mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
                  mock.patch.object(roles, "user_groups", side_effect=lambda u: {"bob": ["bob", "ops"]}.get(u, [u])),
                  mock.patch.object(notifications, "_feature_info", return_value={}),
                  mock.patch.object(notifications.svc, "active", return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('ops')").lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, 'ops')", (rid,))
            conn.execute("INSERT INTO role_grants VALUES (?, 'notifications', 'view')", (rid,))
            conn.execute("INSERT INTO notify_channels (name, kind, config) VALUES ('phone', 'ntfy', ?)",
                         ('{"server": "https://ntfy.sh", "topic": "secret-topic-123"}',))
            self.msg = conn.execute("INSERT INTO notify_messages (ts, event, level, subject, body, mode) "
                                    "VALUES (1, 'job', 'error', 'Backup failed', 'output with s3cret', 'now')").lastrowid
            conn.execute("INSERT INTO notify_deliveries (message_id, channel_id, state, last_error) "
                         "VALUES (?, 1, 'failed', 'HTTP 403 from https://hooks.example/abc')", (self.msg,))
        self.app = support.make_app((notifications.notifications_bp, "/notifications"))
        self.app.before_request(auth.check_access)

    def test_view(self):
        bob, alice = support.client(self.app, "bob"), support.client(self.app, "alice")
        st = bob.get("/notifications/api/state").get_json()
        self.assertEqual(st["channels"], [])
        self.assertEqual(st["messages"][0]["subject"], "Backup failed")
        self.assertEqual(st["messages"][0]["error"], roles.HIDDEN)
        self.assertNotIn("secret-topic-123", str(st))
        self.assertIn("secret-topic-123", str(alice.get("/notifications/api/state").get_json()))
        for path in (f"/notifications/api/messages/{self.msg}", "/notifications/api/mailqueue"):
            self.assertEqual(bob.get(path).status_code, 403, path)
        self.assertEqual(bob.post("/notifications/api/test", json={}).status_code, 403)


class TokensAndRoles(unittest.TestCase):
    """An API token can do what its owner's roles allow, no more, and a
    read-only token stays view whatever the role gives."""

    def setUp(self):
        import time as _time
        from flask.sessions import SecureCookieSessionInterface
        support.clear("roles", "role_grants", "role_groups", "api_tokens")
        self.groups = {"bob": ["bob", "ops"]}
        for p in (mock.patch.object(auth, "get_config", return_value=CONFIG),
                  mock.patch.object(roles, "get_config", return_value=CONFIG),
                  mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
                  mock.patch.object(auth, "account_error", return_value=None),
                  # bob is made up: the account checks of test_apitokens aren't these tests'
                  mock.patch.object(auth, "token_owner_error", return_value=None),
                  mock.patch.object(roles, "user_groups", side_effect=lambda u: self.groups.get(u, [u])),
                  mock.patch.dict(roles.SECTIONS, {"demo": ("Demo", "Test", "manage")})):
            p.start()
            self.addCleanup(p.stop)

        class Sessions(SecureCookieSessionInterface):
            def open_session(self, app, req):
                token = auth.token_session(req.environ, req.path)
                return self.session_class(token) if token is not None else super().open_session(app, req)

            def save_session(self, app, sess, response):
                return None

        self.app = support.make_app((demo_blueprint(), "/demo"))
        self.app.session_interface = Sessions()
        self.app.before_request(auth.check_request_source)
        self.app.before_request(auth.check_api_token)
        self.app.before_request(auth.check_access)
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('ops')").lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, 'ops')", (rid,))
            conn.execute("INSERT INTO role_grants VALUES (?, 'demo', 'operate')", (rid,))
            for token, scope in (("tn_bobfull", "full"), ("tn_bobread", "read")):
                conn.execute("INSERT INTO api_tokens (username, name, token_hash, scope, created) VALUES (?, ?, ?, ?, ?)",
                             ("bob", token, auth.token_hash(token), scope, int(_time.time())))

    def codes(self, token):
        c, h = self.app.test_client(), {"Authorization": f"Bearer {token}"}
        return (c.get("/demo/api/state", headers=h).status_code, c.post("/demo/api/jobs/1/run", headers=h).status_code,
                c.put("/demo/api/jobs/1", headers=h).status_code, c.get("/demo/api/secret", headers=h).status_code)

    def test_full_token_gets_the_role(self):
        self.assertEqual(self.codes("tn_bobfull"), (200, 200, 403, 403))

    def test_read_token_stays_view(self):
        self.assertEqual(self.codes("tn_bobread"), (200, 403, 403, 403))

    def test_leaving_the_group(self):
        self.groups["bob"] = ["bob"]
        self.assertEqual(self.codes("tn_bobfull"), (403, 403, 403, 403), "the token goes with its owner's groups")


class RealTasks(unittest.TestCase):
    """start_task in its own thread, as the pages use it (other tests run tasks
    in place): someone who isn't an administrator gets their task run, and a
    task a role allowed is recorded in Config changes like an administrator's."""

    def setUp(self):
        import tasks
        self.tasks = tasks
        support.clear("roles", "role_grants", "role_groups")
        self.groups = {"bob": ["bob", "ops"], "carol": ["carol"]}
        for p in (mock.patch.object(auth, "get_config", return_value=CONFIG),
                  mock.patch.object(roles, "get_config", return_value=CONFIG),
                  mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
                  mock.patch.object(roles, "user_groups", side_effect=lambda u: self.groups.get(u, [u])),
                  mock.patch.dict(roles.SECTIONS, {"jobs": ("Jobs", "Test", "operate")})):
            p.start()
            self.addCleanup(p.stop)
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES ('ops')").lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, 'ops')", (rid,))
            conn.execute("INSERT INTO role_grants VALUES (?, 'jobs', 'operate')", (rid,))
        bp = Blueprint("jobs", __name__)

        @bp.route("/api/jobs/<int:job_id>/run", methods=["POST"])
        @auth.login_required
        @auth.operate
        def run(job_id):
            return tasks.task_response(tasks.start_task("Job", lambda task: task.write("ran\n")))

        @bp.route("/api/mine", methods=["POST"])
        @auth.login_required
        @auth.for_users
        def mine():
            return tasks.task_response(tasks.start_task("My copy", lambda task: task.write("copied\n")))
        self.app = support.make_app((bp, "/jobs"))
        self.app.before_request(auth.check_access)

    def finished(self, r):
        import time as _time
        task = self.tasks._tasks[r.get_json()["task"]]
        deadline = _time.time() + 10
        while not task.done and _time.time() < deadline:
            _time.sleep(0.02)
        self.assertTrue(task.done)
        return task

    def test_operator_and_regular_user(self):
        from modules import confighistory
        recorded = []

        class Rec:
            def __init__(self, *a):
                recorded.append(a)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False
        with mock.patch.object(confighistory, "recording", Rec):
            op = self.finished(support.client(self.app, "bob").post("/jobs/api/jobs/1/run"))
            own = self.finished(support.client(self.app, "carol").post("/jobs/api/mine"))
        self.assertEqual((op.rc, own.rc), (0, 0), op.text() + own.text())
        self.assertIn("ran", op.text())
        self.assertIn("copied", own.text())
        self.assertEqual([a[2] for a in recorded], ["bob"], "the operator's run is recorded; carol's own copy isn't")


class Access(unittest.TestCase):
    def setUp(self):
        support.clear("roles", "role_grants", "role_groups")
        self.groups = {"bob": ["bob", "backupops"], "carol": ["carol"], "alice": ["alice", "thothnas"]}
        self.cap = "manage"
        patches = [
            mock.patch.object(auth, "get_config", return_value=CONFIG),
            mock.patch.object(roles, "get_config", return_value=CONFIG),
            mock.patch.object(auth, "is_user_in_group", side_effect=lambda u, g: u in ADMINS),
            mock.patch.object(roles, "user_groups", side_effect=lambda u: self.groups.get(u, [])),
            mock.patch.dict(roles.SECTIONS, {"demo": ("Demo", "Test", "manage")}),
            mock.patch.object(roles, "grantable", side_effect=lambda s: self.cap if s == "demo" else None),
            mock.patch("modules.roles.grp.getgrnam", side_effect=lambda n: n if n in ("backupops", "thothnas")
                       else (_ for _ in ()).throw(KeyError(n))),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.app = support.make_app((demo_blueprint(), "/demo"), (roles.roles_bp, "/roles"))
        self.app.before_request(auth.check_access)

    def grant(self, level, group="backupops", section="demo"):
        with get_db() as conn:
            rid = conn.execute("INSERT INTO roles (name) VALUES (?)", (f"r-{level}-{group}-{section}",)).lastrowid
            conn.execute("INSERT INTO role_groups VALUES (?, ?)", (rid, group))
            conn.execute("INSERT INTO role_grants VALUES (?, ?, ?)", (rid, section, level))

    def codes(self, user="bob"):
        c = support.client(self.app, user)
        return (c.get("/demo/api/state").status_code, c.post("/demo/api/jobs/1/run").status_code,
                c.put("/demo/api/jobs/1").status_code, c.get("/demo/api/secret").status_code)

    def test_no_role(self):
        self.assertEqual(self.codes(), (403, 403, 403, 403))

    def test_levels(self):
        self.grant("view")
        self.assertEqual(self.codes(), (200, 403, 403, 403))
        self.grant("operate")
        self.assertEqual(self.codes(), (200, 200, 403, 403), "the highest of the roles counts")
        self.grant("manage")
        self.assertEqual(self.codes(), (200, 200, 200, 403), "admin_required stays with administrators")
        self.assertEqual(self.codes("carol"), (403, 403, 403, 403), "only the group's members")
        self.assertEqual(self.codes("alice"), (200, 200, 200, 200))

    def test_capped_on_every_request(self):
        self.grant("manage")
        self.cap = "view"
        self.assertEqual(self.codes(), (200, 403, 403, 403))
        self.cap = None
        self.assertEqual(self.codes(), (403, 403, 403, 403), "closing a section closes it at once")

    def test_leaving_the_group(self):
        self.grant("manage")
        c = support.client(self.app, "bob")
        self.assertEqual(c.put("/demo/api/jobs/1").status_code, 200)
        self.groups["bob"] = ["bob"]
        self.assertEqual(c.put("/demo/api/jobs/1").status_code, 403)

    def test_admin_group_gives_nothing_through_roles(self):
        self.grant("manage", group="thothnas")
        self.groups["dave"] = ["dave", "thothnas"]
        self.assertEqual(roles._grants("dave"), {}, "a role on the admin group is ignored")

    def test_user_logins_off(self):
        self.grant("manage")
        with mock.patch.object(CONFIG, "user_logins", False):
            self.assertEqual(support.client(self.app, "bob").get("/demo/api/state").status_code, 401)

    def test_roles_api(self):
        c = support.client(self.app, "alice")
        st = c.get("/roles/api/state").get_json()
        self.assertNotIn("thothnas", st["groups"])
        ok = {"name": "Backup ops", "groups": ["backupops"], "grants": {"demo": "operate"}}
        r = c.post("/roles/api/roles", json=ok)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.codes(), (200, 200, 403, 403))
        self.cap = "view"
        for body, why in (({"name": ""}, "name"), ({"groups": ["thothnas"]}, "administrators' group"),
                          ({"groups": ["nope"]}, "no group nope"), ({"grants": {"nope": "view"}}, "no section"),
                          ({"grants": {"demo": "root"}}, "view, operate or manage"),
                          ({"grants": {"demo": "manage"}}, "at most as view"),
                          ({"grants": {"terminal": "view"}}, "administrators only"),
                          ({"name": "Backup ops"}, "another role")):
            with self.subTest(body):
                r = c.post("/roles/api/roles", json={**ok, "grants": {"demo": "view"}, "name": "Other", **body})
                self.assertEqual(r.status_code, 400)
                self.assertIn(why, r.get_json()["error"])
        rid = st and c.get("/roles/api/state").get_json()["roles"][0]["id"]
        self.assertEqual(c.delete(f"/roles/api/roles/{rid}").status_code, 200)
        self.assertEqual(self.codes(), (403, 403, 403, 403))

    def test_sidebar_and_page_level(self):
        self.grant("view")
        with self.app.test_request_context("/demo/api/state"), \
                mock.patch.object(roles, "session", {"username": "bob"}):
            ctx = roles.inject_roles()
            with mock.patch.object(roles, "url_for", side_effect=lambda e: "/" + e.replace(".", "/")):
                self.assertEqual([p["id"] for p in ctx["role_pages"]()], ["demo"])
            self.assertEqual(ctx["section_level"](), "view")
        with self.app.test_request_context("/demo/api/state"), \
                mock.patch.object(roles, "session", {"username": "carol"}):
            self.assertEqual(roles.inject_roles()["role_pages"](), [], "no role, no extra pages")

    def test_config_changes_recorded_for_roles(self):
        """A change a role allows goes in Config changes, put down to that person."""
        from modules import confighistory
        self.grant("manage")
        seen = []
        with mock.patch.object(confighistory, "recording",
                               side_effect=lambda *a, **k: seen.append(a) or mock.MagicMock()), \
                mock.patch.object(confighistory, "is_admin", side_effect=lambda: False):
            self.app.before_request(confighistory.before_request)
            support.client(self.app, "bob").put("/demo/api/jobs/1")
            support.client(self.app, "carol").get("/demo/api/state")
        self.assertEqual([a[2] for a in seen], ["bob"])

    def test_errors_only_their_own(self):
        from modules import errors
        support.clear("error_log")
        errors.record("task", "bob's task", "broke", username="bob")
        errors.record("task", "admin's task", "secret output", username="alice")
        app = support.make_app((errors.errors_bp, "/errors"))
        app.before_request(auth.check_access)
        with mock.patch.dict(roles.SECTIONS, {"errors": ("Errors", "System", "view")}), \
                mock.patch.object(roles, "grantable", side_effect=lambda s: "view" if s == "errors" else None):
            self.grant("view", section="errors")
            mine = support.client(app, "bob").get("/errors/api/errors").get_json()
            everything = support.client(app, "alice").get("/errors/api/errors").get_json()
            self.assertEqual(support.client(app, "bob").delete("/errors/api/errors").status_code, 403)
        self.assertEqual([e["title"] for e in mine], ["bob's task"])
        self.assertEqual(len(everything), 2)

    def test_builtin_made_once(self):
        support.clear("roles", "role_grants", "role_groups")
        from db import set_setting
        set_setting("roles_builtin_made", "")
        with mock.patch.object(roles, "grantable", side_effect=lambda s: roles.SECTIONS[s][2] if s in roles.SECTIONS else None):
            roles.seed_builtin()
            with get_db() as conn:
                rid = conn.execute("SELECT id FROM roles WHERE name = 'Backup operator' AND builtin = 1").fetchone()[0]
                grants = dict(conn.execute("SELECT section, level FROM role_grants WHERE role_id = ?", (rid,)).fetchall())
                conn.execute("DELETE FROM role_grants WHERE role_id = ? AND section = 'rsync'", (rid,))
            self.assertEqual(grants["borgbackup"], "operate")
            self.assertEqual(grants["errors"], "view")
            with get_db() as conn:
                for name in ("Storage watcher", "Viewer"):
                    n = conn.execute("SELECT COUNT(*) FROM role_grants JOIN roles ON roles.id = role_id "
                                     "WHERE roles.name = ? AND builtin = 1", (name,)).fetchone()[0]
                    self.assertGreater(n, 10, name)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM role_grants WHERE level != 'view' AND role_id IN "
                                              "(SELECT id FROM roles WHERE name IN ('Viewer', 'Storage watcher'))")
                                 .fetchone()[0], 0, "watchers only view")
            roles.seed_builtin()
            with get_db() as conn:
                self.assertIsNone(conn.execute("SELECT 1 FROM role_grants WHERE role_id = ? AND section = 'rsync'",
                                               (rid,)).fetchone(),
                                  "an administrator's edit is kept")
        c = support.client(self.app, "alice")
        self.assertEqual(c.delete(f"/roles/api/roles/{rid}").status_code, 400, "built-in: not deleted")

    def test_roles_api_is_for_administrators(self):
        self.grant("manage")
        self.assertEqual(support.client(self.app, "bob").get("/roles/api/state").status_code, 403)


if __name__ == "__main__":
    unittest.main()
