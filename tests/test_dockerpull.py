#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the image download bars (modules/dockerpull.py): Docker's
per-layer events from the Engine API (against a fake Docker socket) and from
`docker compose --progress json`, folded into one bar per image. Runs without
root or Docker:

    python3 tests/test_dockerpull.py
"""

import atexit
import base64
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-dockerpull-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

import tasks  # noqa: E402
from modules import dockerpull as dp  # noqa: E402

MB = 1024 * 1024

# What dockerd sends for `docker pull nginx` with one layer already here
ENGINE_PULL = [
    {"status": "Pulling from library/nginx", "id": "latest"},
    {"status": "Already exists", "progressDetail": {}, "id": "aaa"},
    {"status": "Pulling fs layer", "progressDetail": {}, "id": "bbb"},
    {"status": "Pulling fs layer", "progressDetail": {}, "id": "ccc"},
    {"status": "Waiting", "progressDetail": {}, "id": "ccc"},
    {"status": "Downloading", "progressDetail": {"current": 1 * MB, "total": 4 * MB}, "id": "bbb"},
    {"status": "Downloading", "progressDetail": {"current": 3 * MB, "total": 4 * MB}, "id": "bbb"},
    {"status": "Downloading", "progressDetail": {"current": 1 * MB, "total": 6 * MB}, "id": "ccc"},
    {"status": "Verifying Checksum", "progressDetail": {}, "id": "bbb"},
    {"status": "Download complete", "progressDetail": {}, "id": "bbb"},
    {"status": "Downloading", "progressDetail": {"current": 6 * MB, "total": 6 * MB}, "id": "ccc"},
    {"status": "Download complete", "progressDetail": {}, "id": "ccc"},
    {"status": "Extracting", "progressDetail": {"current": 2 * MB, "total": 4 * MB}, "id": "bbb"},
    {"status": "Pull complete", "progressDetail": {}, "id": "bbb"},
    {"status": "Extracting", "progressDetail": {"current": 6 * MB, "total": 6 * MB}, "id": "ccc"},
    {"status": "Pull complete", "progressDetail": {}, "id": "ccc"},
    {"status": "Digest: sha256:0123"},
    {"status": "Status: Downloaded newer image for nginx:latest"},
]


def bar(task, key=None):
    return task.progress[key] if key else next(iter(task.progress.values()))


class Bar(unittest.TestCase):
    def test_engine_events_fold_into_one_bar(self):
        task = tasks.Task("t")
        b = dp.ImageBar(task, "nginx", "nginx")
        for ev in ENGINE_PULL[:8]:
            self.assertIsNone(dp.engine_event(task, b, ev))
        p = bar(task)
        self.assertEqual((p["current"], p["total"]), (4 * MB, 10 * MB))
        self.assertEqual(p["status"], "Downloading")
        self.assertEqual(p["note"], "1 of 3 layers")
        for ev in ENGINE_PULL[8:]:
            dp.engine_event(task, b, ev)
        b.finish(True)
        p = bar(task)
        self.assertEqual((p["current"], p["total"], p["state"]), (10 * MB, 10 * MB, "done"))
        self.assertEqual(p["note"], "3 of 3 layers")
        out = task.text()
        # One line per layer state, not one per progress event
        self.assertEqual(out.count("bbb: Downloading"), 1)
        self.assertIn("latest: Pulling from library/nginx\n", out)
        self.assertIn("Status: Downloaded newer image", out)

    def test_bar_never_runs_past_the_end(self):
        task = tasks.Task("t")
        b = dp.ImageBar(task, "x", "x")
        b.layer("l", "Downloading", 5, 4)
        self.assertLessEqual(bar(task)["current"], bar(task)["total"])

    def test_small_layer_that_skips_downloading(self):
        task = tasks.Task("t")
        b = dp.ImageBar(task, "x", "x")
        b.layer("l", "Download complete")
        b.layer("l", "Extracting", 100, 300)
        self.assertEqual((bar(task)["current"], bar(task)["total"]), (300, 300))

    def test_error_and_up_to_date(self):
        task = tasks.Task("t")
        b = dp.ImageBar(task, "x", "x")
        self.assertEqual(dp.engine_event(task, b, {"errorDetail": {"message": "boom"}, "error": "boom"}), "boom")
        b2 = dp.ImageBar(task, "y", "y")
        dp.engine_event(task, b2, {"status": "Status: Image is up to date for y:latest"})
        self.assertEqual((bar(task, "y")["state"], bar(task, "y")["status"]), ("done", "Up to date"))


class Refs(unittest.TestCase):
    def test_split_ref(self):
        self.assertEqual(dp.split_ref("nginx"), ("nginx", "latest"))
        self.assertEqual(dp.split_ref("nginx:1.27"), ("nginx", "1.27"))
        self.assertEqual(dp.split_ref("reg:5000/a/b"), ("reg:5000/a/b", "latest"))
        self.assertEqual(dp.split_ref("reg:5000/a/b:v2"), ("reg:5000/a/b", "v2"))
        self.assertEqual(dp.split_ref("a/b@sha256:ff"), ("a/b", "sha256:ff"))

    def test_registry_of(self):
        self.assertEqual(dp.registry_of("nginx"), dp.HUB)
        self.assertEqual(dp.registry_of("linuxserver/plex"), dp.HUB)
        self.assertEqual(dp.registry_of("ghcr.io/a/b"), "ghcr.io")
        self.assertEqual(dp.registry_of("localhost/a"), "localhost")
        self.assertEqual(dp.registry_of("reg:5000/a"), "reg:5000")

    def test_image_re(self):
        for ok in ("nginx", "ghcr.io/a/b:v1", "a/b@sha256:ff"):
            self.assertTrue(dp.IMAGE_RE.match(ok), ok)
        for bad in ("-q", "a b", "", "a;b", "--help"):
            self.assertFalse(dp.IMAGE_RE.match(bad), bad)

    def test_registry_auth(self):
        enc = base64.b64encode(b"me:se:cret").decode()
        hdr = dp.registry_auth("ghcr.io", {"auths": {"ghcr.io": {"auth": enc}}})
        data = json.loads(base64.urlsafe_b64decode(hdr))
        self.assertEqual((data["username"], data["password"]), ("me", "se:cret"))
        hub = dp.registry_auth(dp.HUB, {"auths": {"https://index.docker.io/v1/": {"auth": enc}}})
        self.assertEqual(json.loads(base64.urlsafe_b64decode(hub))["serveraddress"], dp.HUB)
        self.assertEqual(dp.registry_auth("ghcr.io", {}), "")
        self.assertEqual(dp.registry_auth("ghcr.io", {"auths": {"quay.io": {"auth": enc}}}), "")
        # Logins in a credential helper are left to the docker CLI
        self.assertIsNone(dp.registry_auth("ghcr.io", {"auths": {"ghcr.io": {}}, "credsStore": "pass"}))
        self.assertIsNone(dp.registry_auth("ghcr.io", {"credHelpers": {"ghcr.io": "gcr"}}))


class FakeDocker:
    """A Unix socket that answers one request the way dockerd does."""

    def __init__(self, status, lines):
        self.path = os.path.join(tempfile.mkdtemp(dir=TMP), "docker.sock")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(1)
        self.request = b""
        self.thread = threading.Thread(target=self._serve, args=(status, lines), daemon=True)
        self.thread.start()

    def _serve(self, status, lines):
        conn, _ = self.srv.accept()
        while b"\r\n\r\n" not in self.request:
            self.request += conn.recv(4096)
        conn.sendall(f"HTTP/1.0 {status}\r\nContent-Type: application/json\r\n\r\n".encode())
        for ln in lines:
            # Split mid-line, as a stream can be
            data = (json.dumps(ln) + "\r\n").encode()
            conn.sendall(data[:7])
            conn.sendall(data[7:])
        conn.close()
        self.srv.close()


class EngineApi(unittest.TestCase):
    def pull(self, docker, image="nginx", config=None):
        task = tasks.Task("t")
        with mock.patch.object(dp, "SOCKET", docker.path), \
                mock.patch.object(dp, "_docker_config", return_value=config or {}), \
                mock.patch.object(dp, "run_command", side_effect=AssertionError("used the CLI")):
            rc = dp.pull(task, image)
        docker.thread.join(5)
        return task, rc

    def test_pull(self):
        docker = FakeDocker("200 OK", ENGINE_PULL)
        task, rc = self.pull(docker, "nginx")
        self.assertEqual(rc, 0)
        self.assertIn(b"POST /images/create?fromImage=nginx&tag=latest HTTP/1.0", docker.request)
        self.assertNotIn(b"X-Registry-Auth", docker.request)
        p = bar(task)
        self.assertEqual((p["state"], p["current"], p["total"]), ("done", 10 * MB, 10 * MB))

    def test_login_is_sent(self):
        enc = base64.b64encode(b"me:pw").decode()
        docker = FakeDocker("200 OK", ENGINE_PULL[-1:])
        _, rc = self.pull(docker, "ghcr.io/me/app:v1", {"auths": {"ghcr.io": {"auth": enc}}})
        self.assertEqual(rc, 0)
        self.assertIn(b"fromImage=ghcr.io%2Fme%2Fapp&tag=v1", docker.request)
        self.assertIn(b"X-Registry-Auth: ", docker.request)

    def test_error_in_stream(self):
        docker = FakeDocker("200 OK", ENGINE_PULL[:3] + [{"errorDetail": {"message": "no space left"},
                                                          "error": "no space left"}])
        task, rc = self.pull(docker)
        self.assertEqual(rc, 1)
        self.assertEqual(bar(task)["state"], "failed")
        self.assertIn("no space left", task.text())

    def test_error_reply(self):
        docker = FakeDocker("404 Not Found", [{"message": "pull access denied for nope"}])
        task, rc = self.pull(docker, "nope")
        self.assertEqual(rc, 1)
        self.assertIn("pull access denied", task.text())

    def test_cli_without_socket_or_with_helper(self):
        task = tasks.Task("t")
        with mock.patch.object(dp, "SOCKET", os.path.join(TMP, "missing.sock")), \
                mock.patch.object(dp, "run_command", return_value=0) as rc:
            self.assertEqual(dp.pull(task, "nginx"), 0)
        rc.assert_called_once_with(task, ["docker", "pull", "nginx"])
        open(os.path.join(TMP, "present.sock"), "w").close()
        with mock.patch.object(dp, "SOCKET", os.path.join(TMP, "present.sock")), \
                mock.patch.object(dp, "_docker_config", return_value={"credHelpers": {"docker.io": "x"}}), \
                mock.patch.object(dp, "run_command", return_value=0) as rc:
            dp.pull(task, "nginx")
        rc.assert_called_once()


def compose_json(**kw):
    return json.dumps(kw) + "\n"


class Compose(unittest.TestCase):
    def test_compose_json_events(self):
        task = tasks.Task("t")
        f = dp.compose_lines(task)
        img = "Image nginx:latest"
        out = [f(line) for line in [
            compose_json(id=img, status="Working", text="Pulling"),
            compose_json(id="bbb", parent_id=img, status="Working", text="Pulling fs layer"),
            compose_json(id="bbb", parent_id=img, status="Working", text="Downloading",
                         current=MB, total=4 * MB, percent=25, details="1MB"),
            compose_json(id="bbb", parent_id=img, status="Working", text="Downloading",
                         current=2 * MB, total=4 * MB, percent=50, details="2MB"),
        ]]
        self.assertEqual(out, [f"{img} Pulling\n", "bbb: Pulling fs layer\n", "bbb: Downloading\n", None])
        p = bar(task, img)
        self.assertEqual((p["label"], p["current"], p["total"]), ("nginx:latest", 2 * MB, 4 * MB))
        f(compose_json(id="bbb", parent_id=img, status="Done", text="Pull complete", percent=100))
        self.assertEqual(f(compose_json(id=img, status="Done", text="Pulled")), f"{img} Pulled\n")
        self.assertEqual(bar(task, img)["state"], "done")
        # Everything else reads like Compose's plain output
        self.assertEqual(f(compose_json(id="Container web-1", status="Working", text="Starting")),
                         "Container web-1 Starting\n")
        self.assertIsNone(f(compose_json(id="Container web-1", status="Working", text="Starting")))
        self.assertEqual(f(compose_json(id="Image redis", status="Done", text="Skipped",
                                        details="Image is already present locally")),
                         "Image redis Skipped: Image is already present locally\n")
        self.assertNotIn("Image redis", task.progress)
        self.assertEqual(f('{"error":true,"message":"no such service: x"}\n'), "no such service: x\n")
        self.assertEqual(f('{"level":"warning","msg":"version is obsolete","time":"t"}\n'),
                         "warning: version is obsolete\n")
        self.assertEqual(f("plain text\n"), "plain text\n")

    def test_compose_2_names_layers_by_service(self):
        task = tasks.Task("t")
        f = dp.compose_lines(task)
        self.assertEqual(f(compose_json(id="web", text="Pulling", status="")), "web Pulling\n")
        f(compose_json(id="bbb", parent_id="web", text="Pulling fs layer"))
        self.assertEqual(f(compose_json(id="bbb", parent_id="web", text="Downloading", status="[=>  ]  1MB/4MB",
                                        current=MB, total=4 * MB, percent=25)), "bbb: Downloading\n")
        p = bar(task, "web")
        self.assertEqual((p["label"], p["current"], p["total"], p["status"]), ("web", MB, 4 * MB, "Downloading"))
        f(compose_json(id="web", text="Pulled"))
        self.assertEqual(bar(task, "web")["state"], "done")
        f(compose_json(id="db", text="Pulling"))
        self.assertEqual(f(compose_json(id="db", text="Error", status="pull access denied")),
                         "db Error: pull access denied\n")
        self.assertEqual(bar(task, "db")["state"], "failed")

    def test_failed_image(self):
        task = tasks.Task("t")
        f = dp.compose_lines(task)
        f(compose_json(id="Image nope", status="Working", text="Pulling"))
        self.assertEqual(f(compose_json(id="Image nope", status="Error", text="Error", details="denied")),
                         "Image nope Error: denied\n")
        self.assertEqual(bar(task, "Image nope")["state"], "failed")

    def test_json_mode_detection(self):
        def helped(text):
            r = mock.Mock(stdout=text)
            with mock.patch.object(dp.subprocess, "run", return_value=r):
                return dp.compose_json_supported()
        self.assertTrue(helped("      --progress string   Set type of progress output (auto, tty, plain, json, quiet)\n"))
        self.assertFalse(helped("      --progress string   Set type of progress output (auto, tty, plain, quiet)\n"))
        self.assertFalse(helped(""))
        # As the service sees it: no terminal, so wrapped at 80 columns
        self.assertTrue(helped("      --progress string            Set type of progress output (auto,\n"
                               "                                   tty, plain, json, quiet)\n"
                               "      --project-directory string   Specify an alternate working directory\n"))

    def test_run_command_line_filter(self):
        task = tasks.Task("t")
        rc = tasks.run_command(task, [sys.executable, "-c", "print('a'); print('b')"],
                               lines=lambda ln: None if ln.startswith("a") else ln.upper())
        self.assertEqual(rc, 0)
        self.assertTrue(task.text().endswith("B\n"))
        self.assertNotIn("\na\n", task.text())


if __name__ == "__main__":
    unittest.main()
