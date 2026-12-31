#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Whether a newer Docker image is out: the digest a registry gives for an
image's tag, against the digests Docker kept when it pulled the image. That
is one HEAD request per image (Docker Hub doesn't count those against its
pull limit), with the token handshake registries ask for and the logins
saved by `docker login`, so no extra tool is needed."""

import base64
import hashlib
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from db import get_setting, set_setting
from modules import dockerpull, notify

HUB_HOST = "registry-1.docker.io"
HUB_NAMES = ("docker.io", "index.docker.io", "registry-1.docker.io")
DAEMON_JSON = "/etc/docker/daemon.json"
# An index (multi-arch) first: Docker keeps the digest of what the tag
# pointed at, which is the index for most images
ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
))
AGENT = "ThothNAS"
TIMEOUT = 10
WORKERS = 6
# How long a registry's answer is kept; a failure is asked again sooner
CACHE_SECONDS = 15 * 60
FAIL_CACHE_SECONDS = 5 * 60
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PATH_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]+)?$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
HELPER_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

# "repository:tag" -> (when, digest, error)
_cache = {}
_cache_lock = threading.Lock()


class CheckError(Exception):
    pass


# --- Names ---

def familiar(name):
    """The short name docker image ls shows: nginx, not docker.io/library/nginx."""
    for p in ("docker.io/", "index.docker.io/"):
        if name.startswith(p):
            name = name[len(p):]
            break
    return name[len("library/"):] if name.startswith("library/") and name.count("/") == 1 else name


def parse(repository):
    """(registry as docker login names it, host to ask, repository path)."""
    name = familiar(repository)
    registry = dockerpull.registry_of(name)
    if registry == dockerpull.HUB or registry in HUB_NAMES:
        path = name.split("/", 1)[1] if registry in HUB_NAMES else name
        return dockerpull.HUB, HUB_HOST, path if "/" in path else "library/" + path
    return registry, registry, name.split("/", 1)[1]


def _insecure(host):
    """Registries Docker talks to over plain HTTP, as it does: localhost and
    those listed in daemon.json's insecure-registries."""
    if host.split(":")[0] in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        with open(DAEMON_JSON) as f:
            listed = json.load(f).get("insecure-registries") or []
    except (OSError, ValueError, AttributeError):
        return False
    return host in listed or f"http://{host}" in listed


# --- Logins saved by docker login ---

def _helper_credentials(registry):
    config = dockerpull._docker_config()
    host = "docker.io" if registry == dockerpull.HUB else registry
    helpers = config.get("credHelpers") or {}
    name = helpers.get(host) or helpers.get(registry) or config.get("credsStore")
    if not isinstance(name, str) or not HELPER_RE.match(name):
        return None
    try:
        r = subprocess.run([f"docker-credential-{name}", "get"], input=registry, capture_output=True,
                           text=True, timeout=TIMEOUT)
        data = json.loads(r.stdout) if r.returncode == 0 else {}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    user, secret = data.get("Username"), data.get("Secret")
    # "<token>" is an identity token, which needs an OAuth exchange: ask anonymously
    return (user, secret) if user and secret and user != "<token>" else None


def credentials(registry):
    """(user, password) for registry, or None to ask anonymously."""
    auth = dockerpull.registry_auth(registry)
    if auth is None:
        return _helper_credentials(registry)
    if not auth:
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(auth))
    except ValueError:
        return None
    return (data["username"], data.get("password", "")) if data.get("username") else None


# --- The registry ---

def _request(url, method="HEAD", headers=None):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.headers, r.read() if method == "GET" else b""
    except urllib.error.HTTPError as e:
        return e.code, e.headers, b""


def _challenge(header):
    scheme, _, params = (header or "").strip().partition(" ")
    return scheme.lower(), dict(re.findall(r'(\w+)="([^"]*)"', params))


def _authorize(header, registry, path):
    """The Authorization header the registry's 401 asks for, or None."""
    scheme, params = _challenge(header)
    creds = credentials(registry)
    basic = "Basic " + base64.b64encode(f"{creds[0]}:{creds[1]}".encode()).decode() if creds else None
    if scheme == "basic":
        return basic
    realm = params.get("realm", "")
    if scheme != "bearer" or not realm.startswith(("https://", "http://")):
        return None
    query = {"scope": f"repository:{path}:pull"}
    if params.get("service"):
        query["service"] = params["service"]
    url = realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode(query)
    status, _, body = _request(url, "GET", {"Authorization": basic} if basic else None)
    if status in (401, 403) and basic:
        # A stale login: public images can still be checked without it
        status, _, body = _request(url, "GET")
    if status != 200:
        return None
    try:
        data = json.loads(body)
        token = data.get("token") or data.get("access_token")
    except (ValueError, AttributeError):
        return None
    return f"Bearer {token}" if token else None


def _manifest(base, registry, path, tag):
    url = f"{base}/v2/{path}/manifests/{tag}"
    headers = {"Accept": ACCEPT}
    status, hdrs, body = _request(url, headers=headers)
    if status == 401:
        auth = _authorize(hdrs.get("WWW-Authenticate"), registry, path)
        if auth:
            headers["Authorization"] = auth
            status, hdrs, body = _request(url, headers=headers)
    if status == 200 and not hdrs.get("Docker-Content-Digest"):
        # Not every registry says the digest: work it out from the manifest
        status, hdrs, body = _request(url, "GET", headers)
        if status == 200:
            return "sha256:" + hashlib.sha256(body).hexdigest()
    if status == 200:
        digest = hdrs.get("Docker-Content-Digest", "").strip()
        if DIGEST_RE.match(digest):
            return digest
        raise CheckError(f"The registry gave an unknown digest ({digest[:80]})")
    if status in (401, 403):
        raise CheckError("The registry wants a login (log in under Registries below)")
    if status == 404:
        raise CheckError("The registry doesn't have this image or tag (any more)")
    if status == 429:
        raise CheckError("The registry says too many requests; try again later")
    raise CheckError(f"The registry answered with HTTP {status}")


def remote_digest(repository, tag):
    """The digest the registry has for repository:tag now. Raises CheckError."""
    registry, host, path = parse(repository)
    if not HOST_RE.match(host) or not PATH_RE.match(path) or not TAG_RE.match(tag):
        raise CheckError("Not an image name a registry knows")
    schemes = ["https", "http"] if _insecure(host) else ["https"]
    for i, scheme in enumerate(schemes):
        try:
            return _manifest(f"{scheme}://{host}", registry, path, tag)
        except urllib.error.URLError as e:
            if i == len(schemes) - 1:
                reason = getattr(e, "reason", e)
                raise CheckError(f"Couldn't reach {host}: {reason}")
        except (TimeoutError, OSError) as e:
            if i == len(schemes) - 1:
                raise CheckError(f"Couldn't reach {host}: {e or 'it took too long'}")


def _cached_digest(repository, tag, fresh):
    key = f"{repository}:{tag}"
    with _cache_lock:
        hit = _cache.get(key)
    if hit and not fresh and time.time() - hit[0] < (CACHE_SECONDS if hit[1] else FAIL_CACHE_SECONDS):
        return hit[1], hit[2]
    try:
        digest, error = remote_digest(repository, tag), ""
    except CheckError as e:
        digest, error = "", str(e)
    except Exception as e:  # never let one image break the list
        digest, error = "", f"{type(e).__name__}: {e}"
    with _cache_lock:
        _cache[key] = (time.time(), digest, error)
    return digest, error


# --- Docker's own images ---

def _docker_json(args):
    try:
        r = subprocess.run(["docker"] + args, capture_output=True, text=True, timeout=60)
        return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []


def local_images():
    """{"repository:tag": {repository, tag, digests, in_use}} for each tagged
    image. digests are the registry digests Docker kept when it pulled it:
    none for an image built or loaded here."""
    ids = subprocess.run(["docker", "image", "ls", "--quiet", "--no-trunc"], capture_output=True, text=True,
                         timeout=60).stdout.split()
    if not ids:
        return {}
    containers = subprocess.run(["docker", "container", "ls", "--all", "--quiet"], capture_output=True,
                                text=True, timeout=60).stdout.split()
    used = {c.get("Image") for c in _docker_json(["container", "inspect"] + containers)} if containers else set()
    out = {}
    for img in _docker_json(["image", "inspect"] + sorted(set(ids))):
        kept = {}
        for rd in img.get("RepoDigests") or []:
            repo, _, digest = rd.partition("@")
            kept.setdefault(familiar(repo), set()).add(digest)
        for rt in img.get("RepoTags") or []:
            repo, _, tag = rt.rpartition(":")
            if not repo or "/" in tag:
                continue
            repo = familiar(repo)
            item = out.setdefault(f"{repo}:{tag}", {"repository": repo, "tag": tag, "digests": set(),
                                                     "in_use": False})
            item["digests"] |= kept.get(repo, set())
            item["in_use"] = item["in_use"] or img.get("Id") in used
    return out


def statuses(images, fresh=False):
    """{"repository:tag": {status, error, remote}} where status is current,
    available, local (nothing to compare: built or loaded here) or failed."""
    images = list(images)
    out, ask = {}, []
    for i in images:
        key = f"{i['repository']}:{i['tag']}"
        if i["digests"]:
            ask.append(i)
        else:
            out[key] = {"status": "local", "error": "", "remote": ""}
    if ask:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            got = list(pool.map(lambda i: _cached_digest(i["repository"], i["tag"], fresh), ask))
        for i, (digest, error) in zip(ask, got):
            status = "failed" if error else "current" if digest in i["digests"] else "available"
            out[f"{i['repository']}:{i['tag']}"] = {"status": status, "error": error, "remote": digest}
    return out


# --- Notification ---

def check():
    """Tell about newer images for the containers here, once per new version."""
    if notify.mode("images") == "off" or not os.path.exists(dockerpull.SOCKET):
        return
    images = [i for i in local_images().values() if i["in_use"]]
    results = statuses(images, fresh=True)
    available = sorted(k for k, r in results.items() if r["status"] == "available")
    found = {f"{k}@{results[k]['remote']}" for k in available}
    try:
        seen = set(json.loads(get_setting(notify.PREFIX + "images_seen") or "[]"))
    except ValueError:
        seen = set()
    set_setting(notify.PREFIX + "images_seen", json.dumps(sorted(found)))
    if not found - seen:
        return
    n = len(available)
    notify.send("images", f"{n} container image update{'s' if n != 1 else ''} available",
                "Newer versions of these images are out. Update the stacks that use them on the Docker "
                "page, or pull them on its Images tab.\n\n" + "\n".join(available), level="info")


notify.register_check("images", check, 6 * 3600)
