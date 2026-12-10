#!/usr/bin/env python3
"""Ansible execution wrapper"""

import os
import sys
import signal
import subprocess
import logging
import json
import threading
from typing import Callable, Optional
from pathlib import Path

from config import load_config

logger = logging.getLogger(__name__)

_ansible_dir = None


def get_ansible_dir() -> str:
    global _ansible_dir
    if _ansible_dir is None:
        _ansible_dir = load_config().ansible_dir
    return _ansible_dir


def run_playbook(
    playbook: str,
    extra_vars: Optional[dict] = None,
    inventory: Optional[str] = None,
    tags: Optional[list] = None,
    on_output: Optional[Callable[[str], None]] = None,
    timeout: int = 300,
) -> dict:
    """
    Run an ansible-playbook and return result dict with:
      rc, stdout, stderr, success
    """
    ansible_dir = get_ansible_dir()
    playbook_path = os.path.join(ansible_dir, playbook)

    if not os.path.exists(playbook_path):
        msg = f"Playbook not found: {playbook_path}"
        logger.error(msg)
        return {"rc": 1, "stdout": "", "stderr": msg, "success": False}

    if inventory is None:
        inventory = os.path.join(ansible_dir, "inventory", "hosts.yml")

    cmd = [
        "ansible-playbook",
        "-i", inventory,
        playbook_path,
    ]

    if extra_vars:
        cmd += ["--extra-vars", json.dumps(extra_vars)]

    if tags:
        cmd += ["--tags", ",".join(tags)]

    # Inside a background task (only loaded in the server), a Stop request
    # also skips the playbooks still to come.
    tasks = sys.modules.get("tasks")
    task = tasks.current_task() if tasks else None
    if task and task.cancelled:
        return {"rc": 130, "stdout": "", "stderr": "Stopped", "success": False}

    env = os.environ.copy()
    # Built-in default callback with YAML results (community.general.yaml is deprecated)
    env["ANSIBLE_STDOUT_CALLBACK"] = "default"
    env["ANSIBLE_CALLBACK_RESULT_FORMAT"] = "yaml"
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"

    logger.info(f"Running: {' '.join(cmd)}")

    try:
        proc = subprocess.Popen(
            cmd,
            # A fresh /dev/null: the server's own stdin can be left non-blocking
            # by any tool that shared it, and ansible refuses to run then.
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
        if task:
            tasks.attach(proc)

        stdout_lines = []
        stderr_lines = []

        def read_stream(stream, lines, callback):
            for line in stream:
                lines.append(line)
                if callback:
                    callback(line)

        t_out = threading.Thread(target=read_stream, args=(proc.stdout, stdout_lines, on_output))
        t_err = threading.Thread(target=read_stream, args=(proc.stderr, stderr_lines, None))
        t_out.start()
        t_err.start()

        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            return {"rc": -1, "stdout": "", "stderr": "Playbook timed out", "success": False}
        finally:
            if task:
                tasks.detach(proc)

        t_out.join()
        t_err.join()

        stdout = "".join(stdout_lines)
        stderr = "".join(stderr_lines)
        rc = proc.returncode

        if rc != 0:
            logger.error(f"Playbook failed (rc={rc}): {playbook}")
        else:
            logger.info(f"Playbook succeeded: {playbook}")

        return {"rc": rc, "stdout": stdout, "stderr": stderr, "success": rc == 0}

    except FileNotFoundError:
        msg = "ansible-playbook not found. Install Ansible first."
        logger.error(msg)
        return {"rc": 1, "stdout": "", "stderr": msg, "success": False}
    except Exception as e:
        logger.error(f"Playbook error: {e}")
        return {"rc": 1, "stdout": "", "stderr": str(e), "success": False}


def run_adhoc(
    module: str,
    args: str = "",
    hosts: str = "localhost",
    inventory: Optional[str] = None,
) -> dict:
    """Run an ad-hoc ansible command."""
    if inventory is None:
        inventory = os.path.join(get_ansible_dir(), "inventory", "hosts.yml")

    cmd = [
        "ansible",
        hosts,
        "-i", inventory,
        "-m", module,
    ]
    if args:
        cmd += ["-a", args]

    env = os.environ.copy()
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"

    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                timeout=60, env=env)
        return {
            "rc": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "success": result.returncode == 0,
        }
    except Exception as e:
        return {"rc": 1, "stdout": "", "stderr": str(e), "success": False}
