#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Apply steps for restoring a configuration backup (modules/configbackup.py).

Each section that writes system files registers a function that rewrites
them from the database and turns its services on or off to match:

    register_apply("samba", lambda write: apply(WriteTask(write)), "sharing", feature="samba")

The function takes a write(text) callable for its output and returns an exit
code. A restore runs them stage by stage, in STAGES order, so storage is
mounted before the shares on it are exported, and skips those whose feature
isn't installed.
"""

STAGES = ("storage", "mounts", "sharing", "services", "backup")

# name -> {"stage", "fn", "feature"}
APPLY = {}


def register_apply(name, fn, stage, feature=None):
    if stage not in STAGES:
        raise ValueError(f"unknown restore stage {stage!r}")
    APPLY[name] = {"stage": stage, "fn": fn, "feature": feature}


def ordered():
    """[(name, step)] in stage order, then by name."""
    return sorted(APPLY.items(), key=lambda kv: (STAGES.index(kv[1]["stage"]), kv[0]))


class WriteTask:
    """Lets functions written for a task (task.write, run_command's
    task.proc) send their output to a plain write callable."""

    def __init__(self, write):
        self.write = write
        self.proc = None


def result_rc(res, write) -> int:
    """Print a run_playbook() result and return its exit code."""
    for k in ("stdout", "stderr"):
        if (res.get(k) or "").strip():
            write(res[k].rstrip() + "\n")
    return res.get("rc", 0 if res.get("success", True) else 1)
