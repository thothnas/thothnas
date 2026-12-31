#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for modules/imageupdates.py: image names, the registry's token
handshake and logins against a local fake registry, the status of each image
and the notification. Runs without root or Docker:

    python3 tests/test_imageupdates.py
"""

import atexit
import base64
import hashlib
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import db  # noqa: E402

TMP = tempfile.mkdtemp(prefix="tn-imageupdates-test-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
db._db_file = os.path.join(TMP, "test.db")
db.init_db()

from modules import imageupdates as iu, notify  # noqa: E402

OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
PRIVATE_BODY = b'{"schemaVersion": 2}'


class Registry(http.server.BaseHTTPRequestHandler):
    """Public images need an anonymous token; app/private needs a login.
    "nodigest" answers without a Docker-Content-Digest header."""
    tags = {"library/nginx": {"latest": NEW, "1.27": OLD}, "app/private": {"v1": None}}
    requests = []

    def _send(self, code, headers=None, body=b""):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        Registry.requests.append((self.command, self.path, self.headers.get("Authorization")))
        if url.path == "/token":
            q = parse_qs(url.query)
            scope = q.get("scope", [""])[0]
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic ") and base64.b64decode(auth[6:]) != b"me:secret":
                return self._send(401)
            if "app/private" in scope and not auth:
                return self._send(200, body=json.dumps({"token": "anon"}).encode())
            token = "user" if auth else "anon"
            return self._send(200, body=json.dumps({"token": token}).encode())
        parts = url.path.split("/manifests/")
        if len(parts) != 2 or not parts[0].startswith("/v2/"):
            return self._send(404)
        path, tag = parts[0][4:], parts[1]
        auth = self.headers.get("Authorization")
        if not auth:
            realm = f"http://{self.headers['Host']}/token"
            return self._send(401, {"WWW-Authenticate": f'Bearer realm="{realm}",service="fake",'
                                                          f'scope="repository:{path}:pull"'})
        if path == "app/private" and auth != "Bearer user":
            return self._send(401, {"WWW-Authenticate": 'Bearer realm="x"'})
        if tag not in Registry.tags.get(path, {}):
            return self._send(404)
        digest = Registry.tags[path][tag]
        if digest is None:
            return self._send(200, {"Content-Type": "application/vnd.oci.image.index.v1+json"}, PRIVATE_BODY)
        return self._send(200, {"Docker-Content-Digest": digest})

    do_HEAD = do_GET

    def log_message(self, *a):
        pass


class Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.host = f"localhost:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        iu._cache.clear()
        Registry.requests.clear()
        # The fake registry stands in for Docker Hub too
        self.hub = mock.patch.object(iu, "HUB_HOST", self.host)
        self.hub.start()
        self.logins = mock.patch.object(iu.dockerpull, "_docker_config", return_value={})
        self.logins.start()

    def tearDown(self):
        self.hub.stop()
        self.logins.stop()

    def test_parse(self):
        hub = iu.dockerpull.HUB
        self.assertEqual(iu.parse("nginx"), (hub, self.host, "library/nginx"))
        self.assertEqual(iu.parse("docker.io/library/nginx"), (hub, self.host, "library/nginx"))
        self.assertEqual(iu.parse("linuxserver/jellyfin"), (hub, self.host, "linuxserver/jellyfin"))
        self.assertEqual(iu.parse("ghcr.io/immich-app/server"), ("ghcr.io", "ghcr.io", "immich-app/server"))
        self.assertEqual(iu.parse("localhost:5000/app"), ("localhost:5000", "localhost:5000", "app"))
        self.assertEqual(iu.familiar("docker.io/library/nginx"), "nginx")
        self.assertEqual(iu.familiar("docker.io/linuxserver/sonarr"), "linuxserver/sonarr")

    def test_anonymous_token(self):
        self.assertEqual(iu.remote_digest("nginx", "latest"), NEW)
        token_reqs = [r for r in Registry.requests if r[1].startswith("/token")]
        self.assertEqual(len(token_reqs), 1)
        self.assertIn("scope=repository%3Alibrary%2Fnginx%3Apull", token_reqs[0][1])
        self.assertIsNone(token_reqs[0][2])
        self.assertTrue(all(r[0] == "HEAD" for r in Registry.requests if "/manifests/" in r[1]))

    def test_missing_tag_and_bad_name(self):
        with self.assertRaisesRegex(iu.CheckError, "doesn't have"):
            iu.remote_digest("nginx", "nope")
        with self.assertRaisesRegex(iu.CheckError, "Not an image"):
            iu.remote_digest("nginx", "-bad tag")

    def test_login_and_digest_from_body(self):
        with self.assertRaisesRegex(iu.CheckError, "login"):
            iu.remote_digest(f"{self.host}/app/private", "v1")
        auth = base64.b64encode(b"me:secret").decode()
        with mock.patch.object(iu.dockerpull, "_docker_config", return_value={"auths": {self.host: {"auth": auth}}}):
            self.assertEqual(iu.remote_digest(f"{self.host}/app/private", "v1"),
                             "sha256:" + hashlib.sha256(PRIVATE_BODY).hexdigest())

    def test_stale_login_falls_back(self):
        auth = base64.b64encode(b"me:wrong").decode()
        with mock.patch.object(iu.dockerpull, "_docker_config", return_value={"auths": {self.host: {"auth": auth}}}):
            self.assertEqual(iu.remote_digest(f"{self.host}/library/nginx", "latest"), NEW)

    def test_unreachable(self):
        with self.assertRaisesRegex(iu.CheckError, "Couldn't reach"):
            iu.remote_digest("localhost:1/app", "v1")

    def test_statuses_and_cache(self):
        images = [
            {"repository": "nginx", "tag": "latest", "digests": {OLD}},
            {"repository": "nginx", "tag": "1.27", "digests": {OLD}},
            {"repository": "mine", "tag": "dev", "digests": set()},
            {"repository": "nginx", "tag": "gone", "digests": {OLD}},
        ]
        got = iu.statuses(images)
        self.assertEqual(got["nginx:latest"]["status"], "available")
        self.assertEqual(got["nginx:1.27"]["status"], "current")
        self.assertEqual(got["mine:dev"]["status"], "local")
        self.assertEqual(got["nginx:gone"]["status"], "failed")
        self.assertTrue(got["nginx:gone"]["error"])
        n = len(Registry.requests)
        iu.statuses(images)
        self.assertEqual(len(Registry.requests), n, "answers are cached")
        iu.statuses(images, fresh=True)
        self.assertGreater(len(Registry.requests), n)

    def test_notification(self):
        images = {
            "nginx:latest": {"repository": "nginx", "tag": "latest", "digests": {OLD}, "in_use": True},
            "nginx:1.27": {"repository": "nginx", "tag": "1.27", "digests": {OLD}, "in_use": True},
            # Not used by a container: not worth a message
            "x:latest": {"repository": "x", "tag": "latest", "digests": {OLD}, "in_use": False},
        }
        sent = []
        with mock.patch.object(iu, "local_images", return_value=images), \
                mock.patch.object(iu.os.path, "exists", return_value=True), \
                mock.patch.object(notify, "send", side_effect=lambda *a, **k: sent.append(a)):
            iu.check()
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][0], "images")
            self.assertIn("1 container image update available", sent[0][1])
            self.assertIn("nginx:latest", sent[0][2])
            self.assertNotIn("1.27", sent[0][2])
            iu.check()
            self.assertEqual(len(sent), 1, "the same version is told once")
            Registry.tags["library/nginx"]["latest"] = "sha256:" + "c" * 64
            iu.check()
            self.assertEqual(len(sent), 2, "a newer version again is news")
            Registry.tags["library/nginx"]["latest"] = NEW
            db.set_setting(notify.PREFIX + "mode_images", "off")
            iu.check()
            self.assertEqual(len(sent), 2, "off means no registry requests and no message")
            db.set_setting(notify.PREFIX + "mode_images", "weekly")


if __name__ == "__main__":
    unittest.main(verbosity=2)
