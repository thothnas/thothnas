#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""DietPi's own updates, for the Updates page. DietPi's scripts and system
files aren't packages, so apt never lists a new version of them; DietPi's
dietpi-update looks for one and installs it. What it found is read from the
files it leaves for DietPi's login banner (its daily cron job looks too)."""

import os
import re
import subprocess

from i18n import gettext as _
from modules import svc

UPDATER = "/boot/dietpi/dietpi-update"
INSTALL_STAGE = "/boot/dietpi/.install_stage"
UPDATE_FLAG = "/run/dietpi/.update_available"

UNIT = "thothnas-dietpi-update"
LOG = "/run/thothnas-dietpi-update.log"

VERSION_RE = re.compile(r"\d{1,4}(\.\d{1,4}){1,2}")
# Colours, cursor moves, and lines drawn over by the next one
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]")


def _read(path) -> str:
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _installed() -> tuple:
    """The version installed, as "10.10.2", and how many of the fixes DietPi
    offers for it between versions ("live patches") aren't applied yet."""
    text = _read(svc.DIETPI_VERSION)
    parts = []
    for key in ("CORE", "SUB", "RC"):
        m = re.search(rf"^G_DIETPI_VERSION_{key}=['\"]?(\d+)", text, re.M)
        if not m:
            return "", 0
        parts.append(m.group(1))
    return ".".join(parts), len(re.findall(r"^G_LIVE_PATCH_STATUS\[\d+\]='not applied'", text, re.M))


def _number(version) -> tuple:
    return tuple(int(p) for p in version.split("."))


def running() -> bool:
    r = subprocess.run(["systemctl", "is-active", UNIT], capture_output=True, text=True)
    return r.stdout.strip() in ("active", "activating")


def available() -> tuple:
    """The newer version DietPi found, or "", and how many fixes wait. The
    fixes come with a new version, so they only count without one."""
    version, fixes = _installed()
    new = _read(UPDATE_FLAG).strip()
    if not VERSION_RE.fullmatch(new) or (version and _number(new) <= _number(version)):
        new = ""
    return new, 0 if new else fixes


def state() -> dict:
    """What the page's DietPi card shows; {} when this isn't DietPi."""
    if not svc.dietpi() or not os.path.exists(UPDATER):
        return {}
    new, fixes = available()
    busy = running()
    log = _read(LOG)
    m = re.search(r"^TN-RC (\d+)$", log, re.M)
    return {"version": _installed()[0], "available": new, "fixes": fixes, "running": busy,
            # Only while there's still something to install: a later run in a shell may have done it
            "failed": bool(log and not busy and (new or fixes) and (not m or m.group(1) != "0")),
            "log": LOG}


def refused() -> str:
    """Why the update can't be started, or ""."""
    if not state():
        return _("This system isn't DietPi")
    # Until then dietpi-update restarts the system by itself
    if _read(INSTALL_STAGE).strip() != "2":
        return _("DietPi's first setup isn't finished: log in to it as root with SSH first")
    return ""


def clean(text) -> str:
    """DietPi's output without its colours and overwritten progress lines."""
    text = ANSI_RE.sub("", text)
    return "\n".join(line.rstrip("\r").rsplit("\r", 1)[-1] for line in text.split("\n"))


def check():
    """Let DietPi look for a new version, yielding its output's lines. The last
    thing yielded is True when it reached its server, else False."""
    ok = False
    try:
        proc = subprocess.Popen([UPDATER, "2"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace",
                                env={**os.environ, "G_INTERACTIVE": "0"})
    except OSError as e:
        yield str(e)
        yield False
        return
    for line in proc.stdout:
        line = clean(line).rstrip()
        ok = ok or "Got valid latest version" in line
        if line:
            yield line
    yield proc.wait() == 0 and ok
