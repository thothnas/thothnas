#!/usr/bin/env python3
"""Run a scheduled ThothNAS job from cron.

Usage: jobrunner.py kvm-backup <id>
       jobrunner.py compose-job <id>
       jobrunner.py snapraid-aio <id>
       jobrunner.py restic-job|restic-check|restic-forget <id>
       jobrunner.py rsnapshot <level: 1 hourly ... 5 yearly>
       jobrunner.py system-backup 1
       jobrunner.py iperf3 <id>
       jobrunner.py bcachefs-snapshot|bcachefs-scrub <id>
       jobrunner.py btrfs-snapshot|btrfs-scrub|btrfs-balance|btrfs-send <id>
       jobrunner.py zfs-snapshot|zfs-scrub|zfs-replicate <id>
       jobrunner.py clamav <id>
       jobrunner.py samba-recycle 1
       jobrunner.py microvm-backup <id>
       jobrunner.py config-backup 1
       jobrunner.py rsync <id>
       jobrunner.py script-job <id>
       jobrunner.py borg-archive|borg-compact|borg-serve-compact <id>
       jobrunner.py dedupe 1
       jobrunner.py writecache <1 hourly, 2 daily flush>
       jobrunner.py aptmirror <id>
       jobrunner.py cloudsync <id>
       jobrunner.py acme 1
       jobrunner.py power <id>
       jobrunner.py catchup 1   (from the server: jobs missed while the NAS was off)
       jobrunner.py usb-backup <id>   (from udev, when the job's drive is plugged in)
"""

import os
import sys
import subprocess
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from db import get_db  # noqa: E402
from scheduler import JOB_LOG  # noqa: E402


def _write(text):
    sys.stdout.write(text)
    sys.stdout.flush()


def _mail(subject, body, failed=False):
    """A job's result as a notification (the "job" kind)."""
    from modules import notify
    notify.send("job", subject, body, level="error" if failed else "info")


def run_kvm_backup(job_id):
    from modules.kvm import backup_job_cmd
    with get_db() as conn:
        job = conn.execute("SELECT * FROM kvm_backups WHERE id = ?", (job_id,)).fetchone()
    if not job:
        _write(f"KVM backup job {job_id} not found\n")
        return 1
    cmd = backup_job_cmd(dict(job))
    _write(f"$ {' '.join(cmd)}\n")
    return subprocess.run(cmd).returncode


def run_compose_job(job_id):
    from modules.compose import run_job
    with get_db() as conn:
        job = conn.execute("SELECT * FROM compose_jobs WHERE id = ?", (job_id,)).fetchone()
    if not job:
        _write(f"Compose job {job_id} not found\n")
        return 1
    job = dict(job)
    output = []

    def write(text):
        output.append(text)
        _write(text)

    rc = run_job(job, write)
    email = job.get("email") or ""
    if email == "always" or (email == "onerror" and rc != 0):
        status = "OK" if rc == 0 else f"FAILED ({rc})"
        _mail(f"Compose job '{job['name']}' {status}", "".join(output), failed=rc != 0)
    return rc


def run_snapraid_aio(array_id):
    # The AIO script sends its own notifications
    from modules.snapraid import aio_cmd
    cmd = aio_cmd(array_id)
    if not cmd:
        _write(f"SnapRAID array {array_id} not found\n")
        return 1
    _write(f"$ {' '.join(cmd)}\n")
    return subprocess.run(cmd).returncode


def main():
    if len(sys.argv) != 3 or not sys.argv[2].isdigit():
        print(__doc__)
        return 2
    kind, job_id = sys.argv[1], int(sys.argv[2])
    # cron's >> made it with its own umask the first time; the server does too
    from modules import svc
    svc.private_log(JOB_LOG)
    _write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {kind} {job_id}\n")
    from modules import catchup
    if kind == "catchup":
        return catchup.run_missed(_write)
    try:
        catchup.note_start(kind, job_id)
    except Exception as e:
        # Only makes a run look missed; no reason not to do it
        _write(f"The start couldn't be noted: {e}\n")
    if kind == "kvm-backup":
        return run_kvm_backup(job_id)
    if kind == "compose-job":
        return run_compose_job(job_id)
    if kind == "snapraid-aio":
        return run_snapraid_aio(job_id)
    if kind in ("bcachefs-snapshot", "bcachefs-scrub"):
        from modules import bcachefs
        return bcachefs.run_scheduled(kind, job_id, _write)
    # Logging and notifying are handled by the btrfs and zfs modules
    if kind.startswith("btrfs-"):
        from modules import btrfs
        return btrfs.run_scheduled(kind, job_id, _write)
    if kind.startswith("zfs-"):
        from modules import zfs
        return zfs.run_scheduled(kind, job_id, _write)
    if kind == "iperf3":
        from modules import iperf3
        return iperf3.run_scheduled(job_id, _write)
    if kind == "clamav":
        from modules import clamav
        return clamav.run_scheduled(job_id, _write)
    if kind == "samba-recycle":
        from modules import samba
        return samba.empty_recycle(_write)
    if kind == "microvm-backup":
        # tn-microvm-backup sends its own email
        from modules import microvm
        return microvm.run_scheduled(job_id, _write)
    if kind == "rsync":
        # Logging and email are handled by the rsync module
        from modules import rsync
        return rsync.run_scheduled(job_id, _write)
    if kind == "script-job":
        # Logging and notifying are handled by the scripts module
        from modules import scripts
        return scripts.run_scheduled(job_id, _write)
    if kind in ("borg-archive", "borg-compact", "borg-serve-compact"):
        # Logging and notifying are handled by the borgbackup module
        from modules import borgbackup
        return borgbackup.run_scheduled(kind, job_id, _write)
    if kind == "dedupe":
        from modules import dedupe
        return dedupe.run_scheduled(job_id, _write)
    if kind == "writecache":
        from modules import writecache
        return writecache.run_scheduled(job_id, _write)
    if kind == "aptmirror":
        # Logging and notifying are handled by the aptmirror module
        from modules import aptmirror
        return aptmirror.run_scheduled(job_id, _write)
    if kind == "cloudsync":
        # Logging and notifying are handled by the cloudsync module
        from modules import cloudsync
        return cloudsync.run_scheduled(job_id, _write)
    if kind == "power":
        from modules import powersched
        return powersched.run_scheduled(job_id, _write)
    if kind == "acme":
        from modules import acme
        return acme.run_scheduled(job_id, _write)
    if kind == "usb-backup":
        from modules import usbbackup
        return usbbackup.run_plugged(job_id, _write)
    if kind == "config-backup":
        from modules import configbackup
        return configbackup.run_scheduled(_write)
    if kind == "system-backup":
        from modules import sysbackup
        return sysbackup.run_scheduled(_write)
    if kind == "rsnapshot":
        from modules import rsnapshot
        return rsnapshot.run_level(job_id, _write)
    if kind in ("restic-job", "restic-check", "restic-forget"):
        # Logging, locking and email are handled by the restic module
        from modules import restic
        return restic.run_scheduled(kind, job_id, _write)
    print(__doc__)
    return 2


def _log_offset():
    try:
        return os.path.getsize(JOB_LOG)
    except OSError:
        return None


def _record_failure(rc, start, run):
    """Put a failed job on the Errors page, with what it wrote to JOB_LOG
    (cron sends its output there), and send "A scheduled job failed" unless
    the job already sent a notification saying so."""
    from modules.errors import record
    detail = ""
    if start is not None:
        try:
            with open(JOB_LOG, errors="replace") as f:
                f.seek(start)
                detail = f.read()
        except OSError:
            pass
    lines = [ln for ln in detail.splitlines() if ln.strip()]
    title, message = f"Scheduled job {' '.join(sys.argv[1:3])}", lines[-1] if lines else f"Exit code {rc}"
    record("job", title, message, detail + f"\nExit code {rc}\n")
    from modules import notify
    if not notify.reported_failure(run):
        notify.send("jobfail", f"{title} failed: {message}", detail + f"\nExit code {rc}\n", level="error")


if __name__ == "__main__":
    import uuid
    run = os.environ["TN_NOTIFY_RUN"] = uuid.uuid4().hex
    start = _log_offset()
    from modules.confighistory import recording
    with recording(f"Scheduled job {' '.join(sys.argv[1:3])}", "job"):
        rc = main()
    sys.stdout.flush()
    if rc:
        _record_failure(rc, start, run)
    sys.exit(rc)
