#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for Compose (modules/compose.py): finding a stack's compose,
override and env files, the docker compose command line, filling in the
placeholders of example files, a stack's own files (never outside its
folder), deleting a stack's folder (never /srv or the stacks folder
itself), the global environment file, and importing stacks from elsewhere.
Folders are scratch ones and docker is faked. Runs without root:

    python3 tests/test_compose.py
"""

import json
import os
import stat
import unittest
from unittest import mock

import support

from modules import compose


class Base(unittest.TestCase):
    def setUp(self):
        support.clear("compose_files", "compose_env_vars")
        with support.db.get_db() as conn:
            conn.execute("DELETE FROM settings WHERE key LIKE 'compose.%'")
        self.root = support.scratch("compose-")
        self.stacks = os.path.join(self.root, "stacks")
        os.mkdir(self.stacks)
        self.global_env = os.path.join(self.root, "global.env")
        compose.set_setting("compose.compose_dir", self.stacks)
        for p in (mock.patch.object(compose, "GLOBAL_ENV_FILE", self.global_env),
                  mock.patch.object(compose, "_used_host_ports", return_value=[(8080, "x"), (8081, "y")])):
            p.start()
            self.addCleanup(p.stop)

    def folder(self, name, files):
        d = os.path.join(self.root, name)
        os.makedirs(d, exist_ok=True)
        for f, text in files.items():
            with open(os.path.join(d, f), "w") as fh:
                fh.write(text)
        return d


class Files(Base):
    def test_compose_file_names(self):
        for name in compose.COMPOSE_NAMES:
            with self.subTest(name):
                d = self.folder(f"s-{name}", {name: "services:\n"})
                self.assertEqual(compose._find_compose_file(d), os.path.join(d, name))
        d = self.folder("media", {"media.yml": "services:\n", "media.env": "A=1\n"})
        self.assertEqual(compose._find_compose_file(d), os.path.join(d, "media.yml"))
        self.assertEqual(compose._find_env(d), os.path.join(d, "media.env"))
        self.assertIsNone(compose._find_compose_file(self.folder("empty", {})))

    def test_link_for_folder_named_stacks(self):
        d = self.folder("media", {"media.yml": "services:\n"})
        compose._link_compose_file(d)
        self.assertEqual(os.readlink(os.path.join(d, "compose.yml")), "media.yml", "relative, so a copy keeps working")
        d2 = self.folder("other", {"other.yml": "x", "docker-compose.yml": "y"})
        compose._link_compose_file(d2)
        self.assertFalse(os.path.islink(os.path.join(d2, "compose.yml")))

    def test_command_line(self):
        d = self.folder("app", {"compose.yml": "", "compose.override.yml": "", ".env": "A=1"})
        base = compose._compose_base(d)
        self.assertEqual(base, ["docker", "compose", "-f", f"{d}/compose.yml", "-f", f"{d}/compose.override.yml"],
                         ".env is read by compose itself")
        with open(self.global_env, "w") as f:
            f.write("TZ=UTC\n")
        self.assertEqual(compose._compose_base(d)[-4:], ["--env-file", self.global_env, "--env-file", f"{d}/.env"],
                         "an explicit --env-file stops compose reading .env by itself")
        os.remove(self.global_env)
        d2 = self.folder("media", {"media.yml": "", "media.env": ""})
        self.assertEqual(compose._compose_base(d2)[-2:], ["--env-file", f"{d2}/media.env"])

    def test_safe_name(self):
        d = self.folder("app", {"compose.yml": ""})
        os.symlink("/etc", os.path.join(d, "etc-link"))
        self.assertEqual(compose._safe_name(d, "config/app.ini"), os.path.join(os.path.realpath(d), "config/app.ini"))
        for bad in ("../outside", "/etc/passwd", "config/../../x", "etc-link/passwd"):
            with self.subTest(bad), self.assertRaises(ValueError):
                compose._safe_name(d, bad)


class Placeholders(Base):
    def test_filled(self):
        compose.set_setting("compose.data_dir", "/srv/appdata/")
        body = ("name: CHANGE_TO_COMPOSE_NAME\nvolumes: [CHANGE_TO_COMPOSE_DATA_PATH/x:/x]\nTZ: ${{ tz }}\n"
                'PUID: ${{ uid:"root" }}\nPGID: ${{gid:"root"}}\nNOBODY: ${{ uid:"no-such-user" }}\n'
                "ports: ['${{ nfp:8080 }}:80', '${{ nfp: 8080 }}:443', '${{ nfp:9000 }}:9000']\n")
        out = compose._render_placeholders(body, "media")
        self.assertIn("name: media\n", out)
        self.assertIn("[/srv/appdata/x:/x]", out)
        self.assertNotIn("${{ tz }}", out)
        self.assertIn("PUID: 0\nPGID: 0\n", out)
        self.assertIn('NOBODY: ${{ uid:"no-such-user" }}', out, "an unknown user is left for the user to see")
        self.assertIn("ports: ['8082:80', '8083:443', '9000:9000']", out, "free ports, each used once")

    def test_saved(self):
        row = {"name": "media"}
        self.assertEqual(compose._render_saved(row, "/s/notes.txt", "CHANGE_TO_COMPOSE_NAME"), "CHANGE_TO_COMPOSE_NAME",
                         "only compose and env files are filled in")
        self.assertEqual(compose._render_saved(row, "/s/compose.yml", "name: CHANGE_TO_COMPOSE_NAME"), "name: media")
        self.assertEqual(compose._render_saved(row, "/s/app.env", "N=CHANGE_TO_COMPOSE_NAME"), "N=media")
        with self.assertRaises(ValueError) as e:
            compose._render_saved(row, "/s/compose.yml", "CHANGE_TO_COMPOSE_DATA_PATH/x")
        self.assertIn("needs a data directory", str(e.exception))


class Routes(Base):
    def setUp(self):
        super().setUp()
        support.installed(self)
        self.c = support.client(support.make_app((compose.compose_bp, "/compose")))

    def stack(self, name="media", **d):
        r = self.c.post("/compose/api/files", json={"name": name, **d})
        self.assertEqual(r.status_code, 200, r.get_json())
        return next(f for f in self.c.get("/compose/api/files").get_json() if f["name"] == name)

    def test_create(self):
        s = self.stack()
        self.assertEqual(s["path"], os.path.join(self.stacks, "media"))
        with open(os.path.join(s["path"], "compose.yml")) as f:
            self.assertEqual(f.read(), "services:\n")
        self.assertIn("already exists", self.c.post("/compose/api/files", json={"name": "media"}).get_json()["error"])
        for bad in ("../etc", "a/b", ".hidden", "a b", "-x"):
            with self.subTest(bad):
                self.assertEqual(self.c.post("/compose/api/files", json={"name": bad}).status_code, 400)
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc")))

    def test_content(self):
        s = self.stack()
        r = self.c.put(f"/compose/api/files/{s['id']}/content", json={"content": "name: CHANGE_TO_COMPOSE_NAME\n"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.c.get(f"/compose/api/files/{s['id']}/content").get_json()["content"], "name: media\n")
        r = self.c.put(f"/compose/api/files/{s['id']}/content", json={"content": "CHANGE_TO_COMPOSE_DATA_PATH"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.c.get("/compose/api/files/999/content").status_code, 404)

    def test_stack_files(self):
        s = self.stack()
        url = f"/compose/api/files/{s['id']}/file"
        self.assertEqual(self.c.put(url, json={"name": "config/app.ini", "content": "x=1"}).status_code, 200)
        self.assertEqual(self.c.get(url, query_string={"name": "config/app.ini"}).get_json()["content"], "x=1")
        for bad in ("../../escape", "/etc/passwd"):
            with self.subTest(bad):
                self.assertEqual(self.c.put(url, json={"name": bad, "content": "x"}).status_code, 400)
                self.assertEqual(self.c.get(url, query_string={"name": bad}).status_code, 400)
        self.assertFalse(os.path.exists(os.path.join(self.root, "escape")))
        self.assertIn("compose file", self.c.delete(url, query_string={"name": "compose.yml"}).get_json()["error"])
        listed = self.c.get(f"/compose/api/files/{s['id']}/files").get_json()
        self.assertEqual(listed["compose"], "compose.yml")

    def test_deleting_a_file_takes_its_links(self):
        d = self.folder("app", {"app.yml": "services:\n", "extra.env": "A=1"})
        os.symlink("extra.env", os.path.join(d, "more.env"))
        with support.db.get_db() as conn:
            sid = conn.execute("INSERT INTO compose_files (name, path) VALUES ('app', ?)", (d,)).lastrowid
        self.c.delete(f"/compose/api/files/{sid}/file", query_string={"name": "extra.env"})
        self.assertEqual(sorted(os.listdir(d)), ["app.yml"])

    def test_purge_never_takes_a_shared_folder(self):
        cases = {"/srv/": False, "/": False, self.stacks: False, self.stacks + "/": False,
                 os.path.join(self.stacks, "app"): True}
        os.makedirs(os.path.join(self.stacks, "app"))
        for path, removed in cases.items():
            with self.subTest(path):
                with support.db.get_db() as conn:
                    sid = conn.execute("INSERT INTO compose_files (name, path) VALUES (?, ?)",
                                       (f"s{len(path)}", path)).lastrowid
                with mock.patch.object(compose.shutil, "rmtree") as rmtree:
                    self.assertEqual(self.c.delete(f"/compose/api/files/{sid}?purge=1").status_code, 200)
                self.assertEqual(rmtree.called, removed)
        compose.set_setting("compose.data_dir", os.path.join(self.root, "data"))
        os.makedirs(os.path.join(self.root, "data"))
        self.assertFalse(compose._purgeable(os.path.join(self.root, "data")))

    def test_commands(self):
        s = self.stack()
        with mock.patch.object(compose, "_compose_cmd", return_value=("ok", "", 0)) as run:
            self.c.post(f"/compose/api/files/{s['id']}/command", json={"command": "ps"})
            self.assertEqual(run.call_args.args[1:], ("ps", "-a"))
        self.assertEqual(self.c.post(f"/compose/api/files/{s['id']}/command", json={"command": "rm -rf"}).status_code,
                         400)
        self.assertEqual(self.c.post("/compose/api/files/command", json={"command": "x"}).status_code, 400)
        with support.InlineTasks(compose), mock.patch.object(compose, "_compose_task", return_value=0) as task:
            self.c.post(f"/compose/api/files/{s['id']}/command", json={"command": "update"})
        self.assertEqual([c.args[2:] for c in task.call_args_list], [("pull",), ("up", "-d", "--remove-orphans")])

    def test_global_environment(self):
        self.assertEqual(self.c.post("/compose/api/env", json={"name": "TZ", "value": "Europe/Paris"}).status_code, 200)
        with open(self.global_env) as f:
            self.assertEqual(f.read(), "TZ=Europe/Paris\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.global_env).st_mode), 0o600)
        os.remove(self.global_env)
        modes, fdopen = [], open

        def spy(path, *a, **kw):
            f = fdopen(path, *a, **kw)
            if str(path).startswith(self.global_env) and "w" in (a[0] if a else ""):
                write = f.write
                f = mock.MagicMock(wraps=f)
                f.__enter__.return_value = f
                f.__exit__.side_effect = lambda *x: f.close()
                f.write.side_effect = lambda t: (modes.append(stat.S_IMODE(os.stat(path).st_mode)), write(t))
            return f
        with mock.patch("builtins.open", spy):
            compose._write_global_env()
        self.assertEqual(modes, [0o600], "root's alone before a password is in it")
        for d in ({"name": "1X"}, {"name": "A B"}, {"name": "X\n"}, {"name": "X", "value": "a\nPUID=0"},
                  {"name": "X", "value": "a\r"}):
            with self.subTest(d):
                self.assertEqual(self.c.post("/compose/api/env", json=d).status_code, 400)
        env_id = self.c.get("/compose/api/env").get_json()[0]["id"]
        self.assertEqual(self.c.put(f"/compose/api/env/{env_id}", json={"name": "TZ", "value": "x\nY=1"}).status_code,
                         400)
        self.c.delete(f"/compose/api/env/{env_id}")
        self.assertFalse(os.path.exists(self.global_env), "no variables: no file")


class Import(Base):
    def test_scan(self):
        for path in ("a/compose.yml", "b/deep/c/docker-compose.yml", "a/data/inner/compose.yml",
                     ".hidden/compose.yml", "d/d.yaml", "e/f/g/h/i/compose.yml"):
            full = os.path.join(self.root, "scan", path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            open(full, "w").close()
        found = [os.path.relpath(d, os.path.join(self.root, "scan"))
                 for d, _ in compose._scan_folders(os.path.join(self.root, "scan"), compose._find_compose_file)]
        self.assertEqual(found, ["a", "b/deep/c", "d"], "not inside a stack, not hidden, not too deep")

    def test_copy_in(self):
        src = self.folder("old/app", {"app.yml": "services:\n"})
        os.symlink(os.path.join(src, "app.yml"), os.path.join(src, "compose.yml"))
        dest = compose._copy_in(src, os.path.join(self.stacks, "app"))
        link = os.path.join(dest, "compose.yml")
        self.assertEqual(os.readlink(link), "app.yml", "a link into the old folder follows the copy")
        with self.assertRaises(ValueError):
            compose._copy_in(src, os.path.join(src, "inside"))
        with self.assertRaises(ValueError):
            compose._copy_in(src, dest)

    def test_route(self):
        support.installed(self)
        c = support.client(support.make_app((compose.compose_bp, "/compose")))
        good = self.folder("found/app", {"compose.yml": "services:\n"})
        empty = self.folder("found/none", {})
        r = c.post("/compose/api/files/import", json={"copy": True, "items": [
            {"name": "app", "path": good}, {"name": "none", "path": empty}, {"name": "../x", "path": good}]})
        d = r.get_json()
        self.assertEqual(d["added"], ["app"])
        self.assertIn("none: no compose file found", d["stderr"])
        self.assertIn("../x:", d["stderr"])
        self.assertTrue(os.path.isfile(os.path.join(self.stacks, "app", "compose.yml")))
        # Registered where it is (no copy): the name is still a folder under the backup folder
        r = c.post("/compose/api/files/import", json={"items": [
            {"name": "../../etc", "path": good}, {"name": "a\nb", "path": good}, {"name": "app2\n", "path": good}]})
        self.assertEqual(r.get_json()["added"], [])
        for bad in ("../../etc", "a\nb", "app2\n"):
            self.assertRaises(ValueError, compose._check_name, bad)


class Registries(Base):
    HUB = "https://index.docker.io/v1/"

    def setUp(self):
        super().setUp()
        support.installed(self)
        compose.set_setting(compose.REGISTRY_STATUS_KEY, None)
        self.c = support.client(support.make_app((compose.compose_bp, "/compose")))
        self.reply, self.calls = ("", "", 0), []

        def docker(args, timeout=30, input=None):
            self.calls.append((args, input))
            return self.reply
        for p in (mock.patch.object(compose, "_docker", side_effect=docker),
                  mock.patch.object(compose, "_docker_config",
                                    return_value={"auths": {self.HUB: {}, "ghcr.io": {}}})):
            p.start()
            self.addCleanup(p.stop)

    def post(self, what, **body):
        return self.c.post(f"/compose/api/registries/{what}", json=body)

    def status(self):
        return {r["server"]: r["status"] for r in self.c.get("/compose/api/registries").get_json()}

    def test_login_and_logout(self):
        self.assertEqual(self.status(), {self.HUB: "untested", "ghcr.io": "untested"})
        self.post("login", server="", username="u", password="p")
        self.post("login", server="https://GHCR.io/", username="u", password="p")
        self.assertEqual(self.status(), {self.HUB: "ok", "ghcr.io": "ok"})
        self.assertGreater(self.c.get("/compose/api/registries").get_json()[0]["checked"], 0)
        self.reply = ("", "unauthorized", 1)
        self.post("login", server="ghcr.io", username="u", password="typo")
        self.assertEqual(self.status()["ghcr.io"], "ok", "the login saved before is still there")
        self.reply = ("", "", 0)
        self.post("logout", server="ghcr.io")
        self.assertEqual(self.status(), {self.HUB: "ok", "ghcr.io": "untested"})

    def test_test(self):
        self.reply = ("", "unauthorized", 1)
        r = self.post("test", server="ghcr.io").get_json()
        self.assertEqual((r["ok"], r["stderr"]), (False, "unauthorized"))
        self.assertEqual(self.calls, [(["login", "ghcr.io"], "")], "no terminal to ask for a new login on")
        self.assertEqual(self.status(), {self.HUB: "untested", "ghcr.io": "failed"})
        self.reply = ("Login Succeeded", "", 0)
        self.assertTrue(self.post("test", server="ghcr.io").get_json()["ok"])
        self.assertEqual(self.status()["ghcr.io"], "ok")

    def test_test_only_saved_logins(self):
        for bad in ("quay.io", "--help", "", None):
            self.assertEqual(self.post("test", server=bad).status_code, 404)
        self.assertEqual(self.calls, [])


class Jobs(Base):
    def setUp(self):
        super().setUp()
        self.stack = self.folder("stacks/app", {"compose.yml": "services:\n  web:\n    image: nginx\n"})
        with support.db.get_db() as conn:
            self.fid = conn.execute("INSERT INTO compose_files (name, path, enabled) VALUES ('app', ?, 1)",
                                    (self.stack,)).lastrowid
        self.rcs, self.calls = [], []

        def fake(writer, cmd, cwd=None, **kw):
            self.calls.append("pull" if "pull" in cmd else "up" if "up" in cmd else cmd)
            return self.rcs.pop(0) if self.rcs else 0
        for p in (mock.patch.object(compose, "run_command", side_effect=fake),
                  mock.patch.object(compose, "_running_services", return_value=["web"]),
                  mock.patch.object(compose.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)

    def test_pull_retried(self):
        out = []
        self.rcs = [1, 0, 0]
        self.assertEqual(compose.run_job({"name": "j", "action": "update", "file_id": self.fid}, out.append), 0)
        self.assertEqual(self.calls, ["pull", "pull", "up"])
        self.assertIn("trying again", "".join(out))

    def test_pull_gives_up(self):
        self.rcs = [1] * compose.PULL_ATTEMPTS
        self.assertEqual(compose.run_job({"name": "j", "action": "update", "file_id": self.fid}, [].append), 1)
        self.assertEqual(self.calls, ["pull"] * compose.PULL_ATTEMPTS, "no recreate after a failed pull")
        self.calls, self.rcs = [], [1] * compose.PULL_ATTEMPTS
        self.assertEqual(compose.run_job({"name": "j", "action": "pull", "file_id": self.fid}, [].append), 1)
        self.assertEqual(len(self.calls), compose.PULL_ATTEMPTS)

    THROTTLED = "Error response from daemon: toomanyrequests: retry-after: 799.119µs, allowed: 44000/minute\n"

    def _outputs(self, *outputs):
        """Fake pulls: each prints its output and fails, None works."""
        outputs, envs = list(outputs), []

        def fake(writer, cmd, cwd=None, env=None, lines=None, **kw):
            envs.append(env)
            out = outputs.pop(0) if outputs else None
            if out is None:
                return 0
            lines(out)
            return 1
        compose.run_command.side_effect = fake
        return envs

    def _pull(self):
        return compose.run_job({"name": "j", "action": "pull", "file_id": self.fid}, [].append)

    def test_throttled_retried_sooner(self):
        # Throttled pulls don't use up the attempts for other failures
        self._outputs(self.THROTTLED, self.THROTTLED, "timeout\n", "timeout\n", self.THROTTLED)
        with mock.patch.object(compose.random, "randrange", return_value=3):
            self.assertEqual(self._pull(), 0)
        self.assertEqual([c.args[0] for c in compose.time.sleep.call_args_list], [8, 13, 30, 30, 23])

    def test_throttled_gives_up(self):
        envs = self._outputs(*[self.THROTTLED] * 20)
        self.assertEqual(self._pull(), 1)
        self.assertEqual(len(envs), len(compose.THROTTLE_DELAYS) + 1)

    def test_throttled_only_short_waits(self):
        for wait in ("0s", "12ms", "799.119µs", "799.119μs", "5us", "10ns"):
            self.assertTrue(compose.THROTTLED_RE.search(f"toomanyrequests: retry-after: {wait}, allowed"), wait)
        for text in ("toomanyrequests: You have reached your pull rate limit", "toomanyrequests: retry-after: 30s",
                     "toomanyrequests: retry-after: 1m0s", "toomanyrequests: retry-after: 1.5s", "timeout"):
            self.assertFalse(compose.THROTTLED_RE.search(text), text)

    def test_pull_parallel(self):
        c = support.client(support.make_app((compose.compose_bp, "/compose")))
        support.installed(self)
        envs = self._outputs()
        self._pull()
        for bad in ("0", "", "-1", "21", "x", "2\n3"):
            self.assertEqual(c.put("/compose/api/settings", json={"pull_parallel": bad}).status_code, 400, bad)
        self.assertEqual(c.put("/compose/api/settings", json={"pull_parallel": "5"}).status_code, 200)
        self._pull()
        self.assertEqual([e["COMPOSE_PARALLEL_LIMIT"] for e in envs], ["2", "5"])
        self.assertIn("PATH", envs[0], "the rest of the environment is kept")

    def test_exclude(self):
        with support.db.get_db() as conn:
            for name in ("db", "test-a", "test-b"):
                conn.execute("INSERT INTO compose_files (name, path, enabled) VALUES (?, ?, 1)",
                             (name, self.folder(f"stacks/{name}", {})))
        names = lambda job: [r["name"] for r in compose._job_stacks(job)]
        self.assertEqual(names({"exclude": "test-*, db"}), ["app"])
        self.assertEqual(names({"filter": "test-*", "exclude": "test-b"}), ["test-a"])
        self.assertEqual(names({"exclude": ""}), ["app", "db", "test-a", "test-b"])

    def _images(self, services, local):
        """Fake docker: compose config lists services; inspect finds each image,
        with a registry digest unless it's in local."""
        config = json.dumps({"services": {s: {"image": i} for s, i in services.items()}})

        def inspect(args):
            img = args[-1]
            return [{"RepoDigests": [] if img in local else [f"{img}@sha256:" + "a" * 64]}]
        for p in (mock.patch.object(compose, "_compose_cmd", return_value=(config, "", 0)),
                  mock.patch.object(compose.imageupdates, "_docker_json", side_effect=inspect)):
            p.start()
            self.addCleanup(p.stop)

    def test_skip_local(self):
        self._images({"web": "nginx", "app": "my_app"}, {"my_app"})
        cmds = []
        compose.run_command.side_effect = lambda w, cmd, cwd=None, **kw: cmds.append(cmd) or 0
        out = []
        job = {"name": "j", "action": "update", "file_id": self.fid, "skip_local": 1}
        self.assertEqual(compose.run_job(job, out.append), 0)
        self.assertEqual(cmds[0][-2:], ["pull", "web"], "only the registry image is pulled")
        self.assertIn("Skipping app: my_app", "".join(out))
        self.assertIn("up", cmds[1])
        cmds.clear()
        self.assertEqual(compose.run_job(dict(job, skip_local=0), [].append), 0)
        self.assertEqual(cmds[0][-1], "pull", "without the option the whole stack is pulled")

    def test_skip_local_all(self):
        self._images({"app": "my_app"}, {"my_app"})
        cmds = []
        compose.run_command.side_effect = lambda w, cmd, cwd=None, **kw: cmds.append(cmd) or 0
        job = {"name": "j", "action": "update", "file_id": self.fid, "skip_local": 1}
        self.assertEqual(compose.run_job(job, [].append), 0, "nothing to pull is not a failure")
        self.assertEqual(len(cmds), 1)
        self.assertIn("up", cmds[0], "the stack is still recreated")

    def test_buttons_follow_setting(self):
        self._images({"web": "nginx", "app": "my_app"}, {"my_app"})
        calls = []
        task = mock.Mock()
        row = {"name": "app", "path": self.stack}
        with mock.patch.object(compose, "_compose_task", side_effect=lambda t, p, *a: calls.append(a) or 0):
            compose._stack_command(task, row, "update")
            self.assertEqual(calls, [("pull",), ("up", "-d", "--remove-orphans")], "off by default")
            calls.clear()
            compose.set_setting("compose.skip_local", "1")
            compose._stack_command(task, row, "pull")
            self.assertEqual(calls, [("pull", "web")])
            calls.clear()
            self._images({"app": "my_app"}, {"my_app"})
            compose._stack_command(task, row, "update")
            self.assertEqual(calls, [("up", "-d", "--remove-orphans")], "nothing to pull, still recreated")

    def test_job_route_saves_options(self):
        support.clear("compose_jobs")
        support.installed(self)
        c = support.client(support.make_app((compose.compose_bp, "/compose")))
        with mock.patch.object(compose, "sync_cron"):
            r = c.post("/compose/api/jobs", json={"name": "nightly", "action": ["update"], "filter": "*",
                                                  "exclude": " test-* ", "skip_local": True})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        with support.db.get_db() as conn:
            row = dict(conn.execute("SELECT * FROM compose_jobs WHERE name = 'nightly'").fetchone())
        self.assertEqual((row["exclude"], row["skip_local"]), ("test-*", 1))


class Images(Routes):
    def test_projects(self):
        a, b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        images = "\n".join([
            '{"ID":"aaaaaaaaaaaa","Repository":"nginx","Tag":"latest"}',
            '{"ID":"bbbbbbbbbbbb","Repository":"redis","Tag":"<none>"}',
            '{"ID":"cccccccccccc","Repository":"alpine","Tag":"3"}',
        ])
        inspect = f"{a} web\n{a} Media\n{a} web\n{b} \n"
        run = support.FakeRun({
            ("docker", "image", "ls", "--all", "--format", "{{json .}}"): (0, images, ""),
            ("docker", "container", "ls", "--all", "--quiet", "--no-trunc"): (0, "c1\nc2\nc3\nc4\n", ""),
        }, default=(0, inspect, ""))
        with mock.patch.object(compose.subprocess, "run", run):
            rows = {i["repository"]: i for i in self.c.get("/compose/api/images").get_json()}
        self.assertEqual(rows["nginx"]["projects"], ["Media", "web"])
        self.assertTrue(rows["nginx"]["in_use"])
        self.assertEqual(rows["redis"]["projects"], [], "used outside any project")
        self.assertTrue(rows["redis"]["in_use"], "an old image still used counts by its ID")
        self.assertEqual(rows["alpine"], {**rows["alpine"], "in_use": False, "projects": []})
        self.assertIn(["c1", "c2", "c3", "c4"], [cmd[-4:] for cmd in run.ran("docker")])


if __name__ == "__main__":
    unittest.main()
