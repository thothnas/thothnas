#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Progress bars for Docker image downloads. Docker reports a pull layer by
layer, as JSON from the Engine API or from `docker compose --progress json`;
ImageBar folds those layers into one bar per image on the task, and the text
log gets a line only when a layer's state changes, not for every byte."""

import base64
import json
import os
import re
import socket
import subprocess
from urllib.parse import urlencode

from tasks import run_command

SOCKET = "/var/run/docker.sock"
HUB = "https://index.docker.io/v1/"
# An image reference: no spaces, and no leading dash so it can't be an option
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,511}$")

# Layer states; after these a layer's bytes are all downloaded
DOWNLOADED = {"Verifying Checksum", "Download complete", "Extracting", "Pull complete"}
FINISHED = {"Pull complete", "Already exists"}
LAYER_STATES = DOWNLOADED | FINISHED | {"Pulling fs layer", "Waiting", "waiting", "Downloading", "Preparing"}


class ImageBar:
    """One image's bar: the bytes downloaded of all its layers' known sizes."""

    def __init__(self, task, key, label):
        self.task, self.key, self.label = task, key, label
        self.layers = {}
        self.state = "running"
        self._publish("Waiting")

    def layer(self, lid, phase, current=0, total=0) -> bool:
        """Record a layer event. True when the layer's state changed."""
        lay = self.layers.setdefault(lid, {"phase": "", "size": 0, "got": 0})
        changed = lay["phase"] != phase
        lay["phase"] = phase
        current, total = int(current or 0), int(total or 0)
        if phase == "Downloading":
            lay["size"] = total or lay["size"]
            lay["got"] = min(current, lay["size"]) if lay["size"] else current
        elif phase == "Extracting" and not lay["size"]:
            # A small layer can skip Downloading; extraction counts the same bytes
            lay["size"] = lay["got"] = total
        elif phase in DOWNLOADED:
            lay["got"] = lay["size"]
        if self.state == "running":
            self._publish()
        return changed

    def finish(self, ok, status=None):
        self.state = "done" if ok else "failed"
        if ok:
            # Docker's containerd image store can leave a layer at "Download complete"
            for lay in self.layers.values():
                lay["got"], lay["phase"] = lay["size"], "Pull complete"
        self._publish(status or ("Done" if ok else "Failed"))

    def _publish(self, status=None):
        lays = self.layers.values()
        phases = {lay["phase"] for lay in lays}
        if status is None:
            status = ("Extracting" if "Extracting" in phases else
                      "Downloading" if phases - FINISHED - {"Pulling fs layer", "Waiting", "waiting", "Preparing"} else
                      "Waiting")
        done = sum(1 for lay in lays if lay["phase"] in FINISHED)
        self.task.set_progress(
            self.key, label=self.label, bytes=True, status=status, state=self.state,
            current=sum(lay["got"] for lay in lays), total=sum(lay["size"] for lay in lays),
            note=f"{done} of {len(self.layers)} layers" if self.layers else "")


# --- docker pull through the Engine API ---

def split_ref(image):
    """(fromImage, tag) for the Engine API. Without a tag it would pull every tag."""
    if "@" in image:
        return tuple(image.split("@", 1))
    if ":" in image.rsplit("/", 1)[-1]:
        return tuple(image.rsplit(":", 1))
    return image, "latest"


def registry_of(name):
    first = name.split("/", 1)[0]
    if "/" in name and ("." in first or ":" in first or first == "localhost"):
        return first
    return HUB


def _docker_config():
    path = os.path.join(os.environ.get("DOCKER_CONFIG") or os.path.expanduser("~/.docker"), "config.json")
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def registry_auth(registry, config=None):
    """The X-Registry-Auth header for registry: "" to pull anonymously, None
    when the login is kept by a credential helper only the docker CLI can ask."""
    config = _docker_config() if config is None else config
    if not isinstance(config, dict):
        return ""
    auths = config.get("auths") or {}
    names = [registry] + (["index.docker.io", "docker.io", "https://index.docker.io/v1"] if registry == HUB
                          else [f"https://{registry}", f"http://{registry}"])
    entry = next((auths[n] for n in names if isinstance(auths.get(n), dict)), None)
    host = "docker.io" if registry == HUB else registry
    if entry and entry.get("auth"):
        try:
            user, _, password = base64.b64decode(entry["auth"]).decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            return None
        data = {"username": user, "password": password, "serveraddress": registry}
    elif entry and entry.get("identitytoken"):
        data = {"identitytoken": entry["identitytoken"], "serveraddress": registry}
    elif (config.get("credHelpers") or {}).get(host) or (config.get("credHelpers") or {}).get(registry) \
            or (entry is not None and config.get("credsStore")):
        return None
    else:
        return ""
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode()


def _open_pull(image, auth):
    """Start the pull. HTTP/1.0 so the reply is a plain stream that ends when
    the connection closes, with no chunked encoding to undo."""
    name, tag = split_ref(image)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(SOCKET)
    head = (f"POST /images/create?{urlencode({'fromImage': name, 'tag': tag})} HTTP/1.0\r\n"
            "Host: docker\r\nContent-Length: 0\r\n")
    if auth:
        head += f"X-Registry-Auth: {auth}\r\n"
    s.sendall((head + "\r\n").encode())
    return s


def engine_event(task, bar, ev):
    """Show one Engine API pull event. Returns an error message, or None."""
    if not isinstance(ev, dict):
        return None
    err = ev.get("error") or (ev.get("errorDetail") or {}).get("message")
    if err:
        task.write(f"{err}\n")
        return err
    status, lid = ev.get("status") or "", ev.get("id") or ""
    if lid and (status in LAYER_STATES or "progressDetail" in ev) and not status.startswith("Pulling from"):
        detail = ev.get("progressDetail") or {}
        if bar.layer(lid, status, detail.get("current"), detail.get("total")):
            task.write(f"{lid}: {status}\n")
    elif status:
        task.write(f"{lid}: {status}\n" if lid else f"{status}\n")
        if "Image is up to date" in status:
            bar.finish(True, "Up to date")
    return None


def _api_pull(task, image):
    """Pull through the Engine API. None when it can't be used here, so the
    caller falls back to the docker CLI."""
    if not os.path.exists(SOCKET):
        return None
    auth = registry_auth(registry_of(split_ref(image)[0]))
    if auth is None:
        return None
    try:
        s = _open_pull(image, auth)
    except OSError:
        return None
    task.write(f"$ docker pull {image}\n")
    bar = ImageBar(task, image, image)
    buf, head, error = b"", None, None
    try:
        s.settimeout(1)
        while True:
            if task.cancelled:
                # Closing the connection makes dockerd give up the pull
                bar.finish(False, "Stopped")
                return 130
            try:
                data = s.recv(65536)
            except socket.timeout:
                continue
            if not data:
                break
            buf += data
            if head is None:
                if b"\r\n\r\n" not in buf:
                    continue
                head, buf = buf.split(b"\r\n\r\n", 1)
            *done, buf = buf.split(b"\n")
            for raw in done:
                error = _api_line(task, bar, head, raw) or error
        if buf.strip():
            error = _api_line(task, bar, head, buf) or error
    except OSError as e:
        error = str(e)
        task.write(f"{e}\n")
    finally:
        s.close()
    if head is None:
        task.write("Docker closed the connection without an answer\n")
        error = error or "no answer"
    if error:
        bar.finish(False)
        return 1
    if bar.state == "running":
        bar.finish(True)
    return 0


def _api_line(task, bar, head, raw):
    raw = raw.strip()
    if not raw:
        return None
    try:
        ev = json.loads(raw)
    except ValueError:
        task.write(raw.decode(errors="replace") + "\n")
        return None
    status = head.split(b"\r\n", 1)[0].split()
    if len(status) > 1 and not status[1].startswith(b"2"):
        # An error reply is {"message": ...}
        msg = (ev.get("message") if isinstance(ev, dict) else None) or raw.decode(errors="replace")
        task.write(f"{msg}\n")
        return msg
    return engine_event(task, bar, ev)


def pull(task, image):
    """docker pull with a progress bar; the docker CLI when the Engine API
    can't be used (no socket, or a login kept by a credential helper)."""
    rc = _api_pull(task, image)
    return run_command(task, ["docker", "pull", image]) if rc is None else rc


# --- docker compose --progress json ---

def compose_json_supported() -> bool:
    """Older Compose has --progress without the json mode. Without a terminal
    the help is wrapped narrow, so the list of modes can span two lines."""
    try:
        r = subprocess.run(["docker", "compose", "--help"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    m = re.search(r"--progress\b[^(\n]*\(([^)]*)\)", r.stdout)
    return bool(m and "json" in re.split(r"[,\s]+", m.group(1)))


def compose_lines(task):
    """A run_command line filter for `docker compose --progress json`: layer
    events move the bars, other events become the lines Compose would print.
    Compose 5 names a layer's parent "Image <image>"; Compose 2 names it by
    service, and puts an error's message in status rather than details."""
    bars, seen = {}, set()

    def bar_for(key):
        if key not in bars:
            label = key[len("Image "):] if key.startswith("Image ") else key
            bars[key] = ImageBar(task, key, label)
        return bars[key]

    def handle(line):
        text = line.strip()
        if not text.startswith("{"):
            return line
        try:
            ev = json.loads(text)
        except ValueError:
            return line
        if not isinstance(ev, dict):
            return line
        if ev.get("error") is True:
            return f"{ev.get('message', '')}\n"
        if "level" in ev and "msg" in ev:
            return f"{ev['level']}: {ev['msg']}\n"
        eid, parent = str(ev.get("id") or ""), str(ev.get("parent_id") or "")
        what, status, details = str(ev.get("text") or ""), str(ev.get("status") or ""), str(ev.get("details") or "")
        if not eid and not what:
            return line  # not a progress event (a build's output, say): show it as it came
        failed = status.lower() == "error" or what == "Error"
        message = details or (status if status.lower() not in ("", "error", "working", "done", "warning") else "")
        if parent and eid:
            # A layer of the image being pulled for parent
            if failed:
                bar_for(parent).finish(False)
                return f"{eid}: {message or what}\n"
            return f"{eid}: {what}\n" if bar_for(parent).layer(eid, what, ev.get("current"), ev.get("total")) else None
        if what == "Pulling" or eid in bars:
            bar = bar_for(eid)
            if failed:
                bar.finish(False)
            elif what == "Pulled" or (status.lower() == "done" and what != "Pulling"):
                bar.finish(True)
            elif what == "Interrupted":
                bar.finish(False, "Stopped")
        out = " ".join(x for x in (eid, what) if x)
        if message and (failed or status.lower() == "warning" or what == "Skipped"):
            out += f": {message}"
        if not out or out in seen:
            return None
        seen.add(out)
        return out + "\n"

    return handle
