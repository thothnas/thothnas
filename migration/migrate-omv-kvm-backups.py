#!/usr/bin/env python3
#
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
"""One-off move of openmediavault-kvm VM backups to ThothNAS (not part of ThothNAS).

1. Jobs: copies the backup jobs in OMV's config.xml into ThothNAS's kvm_backups
   table and rewrites ThothNAS's cron file. A job with the same VM and folder
   already in ThothNAS is left alone.
2. Restore points: adds the rows of /etc/omv-backup-vm.list, and any backups
   found in the jobs' folders, to /etc/thothnas/backup-vm.list.
3. Checkpoints: renames each VM's omvbak-* libvirt checkpoints, the qcow2 dirty
   bitmaps behind them and the names in the chain manifests to thothbak-*, so
   incremental chains carry on and tn-backup-vm cleans them up. The disks must
   not be in use, so running VMs are skipped unless --shutdown is given. If a
   rename fails half way, that VM's backup checkpoints are removed instead, and
   its next backup is a full one.

Run it as root with --dry-run first. Every file it changes is copied to
/root/omv-kvm-migration-<time>/ first.
"""

import argparse
import csv
import glob
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET

OLD, NEW = "omvbak-", "thothbak-"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")

args = None
backup_dir = None


def say(msg=""):
    print(msg, flush=True)


def change(msg):
    """Report a change; True if it should be made (not a dry run)."""
    say("  " + ("[dry run] would " if args.dry_run else "") + msg)
    return not args.dry_run


def keep_copy(path):
    """Copy a file into the backup folder before it's changed."""
    if args.dry_run or not os.path.exists(path):
        return
    dest = os.path.join(backup_dir, path.lstrip("/").replace("/", "__"))
    if not os.path.exists(dest):
        shutil.copy2(path, dest)


def run(cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {(r.stderr or r.stdout).strip()}")
    return r


def virsh(*a, check=True):
    return run(["virsh", "-q", "-c", args.connect, *a], check=check)


def truthy(v):
    return (v or "").strip().lower() in ("1", "true", "yes", "y", "on")


# --- 1. jobs -----------------------------------------------------------------

def omv_jobs():
    if not os.path.exists(args.omv_config):
        say(f"  no OMV config at {args.omv_config}, so no jobs to copy")
        return []
    root = ET.parse(args.omv_config).getroot()
    return [{c.tag: (c.text or "") for c in el} for el in root.findall(".//services/kvm/jobs/job")]


def cron_of(j):
    ex = j.get("execution") or "exactly"
    if ex != "exactly":
        return "@" + ex

    def field(v, every):
        v = (v or "*").strip()
        return f"*/{v}" if every and v != "*" else v

    return " ".join([
        field(j.get("minute"), truthy(j.get("everynminute"))),
        field(j.get("hour"), truthy(j.get("everynhour"))),
        field(j.get("dayofmonth"), truthy(j.get("everyndayofmonth"))),
        (j.get("month") or "*").strip(),
        (j.get("dayofweek") or "*").strip(),
    ])


def import_jobs():
    say("== Backup jobs")
    jobs = omv_jobs()
    paths = [j["path"] for j in jobs if j.get("vmname") and j.get("path")]
    added = 0
    if jobs:
        keep_copy(args.db)
        with sqlite3.connect(args.db) as conn:
            have = {(r[0], r[1].rstrip("/"))
                    for r in conn.execute("SELECT vm_name, backup_path FROM kvm_backups")}
            for j in jobs:
                vm, path = j.get("vmname", ""), j.get("path", "")
                if not vm or not path:
                    continue
                if (vm, path.rstrip("/")) in have:
                    say(f"  {vm} -> {path}: already in ThothNAS")
                    continue
                email = None
                if truthy(j.get("sendemail")):
                    email = "onerror" if truthy(j.get("emailonerror")) else "always"
                row = {
                    "name": (j.get("comment") or "").strip() or f"{vm} backup",
                    "vm_name": vm, "backup_path": path,
                    "enabled": 1 if truthy(j.get("enable")) else 0,
                    "cron": cron_of(j),
                    "keep_count": int(j.get("keep") or 0),
                    "compress": 1 if truthy(j.get("compression")) else 0,
                    "incremental": 1 if truthy(j.get("incremental")) else 0,
                    "full_interval": int(j.get("fullinterval") or 0),
                    "poweroff": 1 if truthy(j.get("poweroff")) else 0,
                    "samefmt": 1 if truthy(j.get("samefmt")) else 0,
                    "email": email,
                }
                desc = (f"add job '{row['name']}': {vm} -> {path}, '{row['cron']}'"
                        f"{'' if row['enabled'] else ' (disabled)'}, keep {row['keep_count']}"
                        f"{', incremental' if row['incremental'] else ''}"
                        f"{', email ' + email if email else ''}")
                if change(desc):
                    conn.execute(f"INSERT INTO kvm_backups ({', '.join(row)}) "
                                 f"VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
                    added += 1
                have.add((vm, path.rstrip("/")))
    if added:
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from scheduler import sync_cron; "
                "sys.exit(0 if sync_cron() else 1)")
        r = subprocess.run([sys.executable, "-c", code, args.thothnas_dir], cwd=args.thothnas_dir)
        say("  ThothNAS's cron file rewritten" if r.returncode == 0
            else "  couldn't rewrite ThothNAS's cron file: save any job on the KVM page to do it")

    omv_cron = "/etc/cron.d/omv-backup-vm"
    if os.path.exists(omv_cron):
        with open(omv_cron) as f:
            active = [l for l in f if "omv-backup-vm" in l and not l.lstrip().startswith("#")]
        if active:
            if args.disable_omv_cron:
                if change(f"move {omv_cron} into {backup_dir} (OMV's jobs would run as well)"):
                    shutil.move(omv_cron, os.path.join(backup_dir, "cron.d__omv-backup-vm"))
            else:
                say(f"  WARNING: {omv_cron} still runs {len(active)} job(s). Rerun with "
                    "--disable-omv-cron, or the VMs are backed up twice.")
    return paths


# --- 2. restore points --------------------------------------------------------

def read_list(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [r for r in csv.reader(f) if len(r) >= 5]


def exists_on_disk(path, vm, date):
    vm_dir = os.path.join(path, vm)
    if os.path.isdir(os.path.join(vm_dir, date)):
        return True
    for m in glob.glob(os.path.join(vm_dir, "*", "manifest")):
        with open(m) as f:
            if any(line.split("|")[1:2] == [date] for line in f):
                return True
    return False


def size(files):
    return sum(os.path.getsize(f) for f in files if os.path.isfile(f))


def scan(path):
    """Restore points under a backup folder, as tn-backup-vm lays them out:
    <path>/<vm>/<date>/ holding <vm>_<date>.xml, with a manifest if it's a chain."""
    found = []
    for vm_dir in sorted(glob.glob(os.path.join(glob.escape(path), "*", ""))):
        vm = os.path.basename(vm_dir.rstrip("/"))
        for d in sorted(glob.glob(os.path.join(glob.escape(vm_dir), "*", ""))):
            date = os.path.basename(d.rstrip("/"))
            if not DATE_RE.match(date) or not os.path.isfile(os.path.join(d, f"{vm}_{date}.xml")):
                continue
            manifest = os.path.join(d, "manifest")
            if os.path.isfile(manifest):
                with open(manifest) as f:
                    for line in f:
                        p = line.strip().split("|")
                        if len(p) >= 2 and DATE_RE.match(p[1]):
                            found.append((vm, p[1], size(glob.glob(os.path.join(glob.escape(d), f"*_{p[1]}_*.qcow2")))))
            else:
                found.append((vm, date, size(glob.glob(os.path.join(glob.escape(d), "**"), recursive=True))))
    return found


def import_list(job_paths):
    say("== Restore points")
    omv_rows = read_list(args.omv_list)
    have = {(r[1].rstrip("/"), r[2], r[3]) for r in read_list(args.list)}
    new = []

    def add(uid, path, vm, date, used, why):
        key = (path.rstrip("/"), vm, date)
        if key not in have:
            have.add(key)
            new.append([uid, path.rstrip("/"), vm, date, str(used)])
            say(f"  {vm} {date} in {path} ({why})")

    for r in omv_rows:
        if exists_on_disk(r[1], r[2], r[3]):
            add(r[0], r[1], r[2], r[3], r[4], "from OMV's list")
        else:
            say(f"  skipped {r[2]} {r[3]} in {r[1]}: no longer on disk")
    paths = {p.rstrip("/") for p in job_paths} | {r[1].rstrip("/") for r in omv_rows}
    if os.path.exists(args.db):
        with sqlite3.connect(args.db) as conn:
            paths |= {r[0].rstrip("/") for r in conn.execute("SELECT backup_path FROM kvm_backups") if r[0]}
    for p in sorted(paths):
        if os.path.isdir(p):
            for vm, date, used in scan(p):
                add(str(uuid.uuid4()), p, vm, date, used, "found in the folder")
    if not new:
        say("  nothing to add")
    elif change(f"add {len(new)} restore point(s) to {args.list}"):
        keep_copy(args.list)
        os.makedirs(os.path.dirname(args.list), exist_ok=True)
        lead = ""
        if os.path.exists(args.list) and os.path.getsize(args.list):
            with open(args.list, "rb") as f:
                f.seek(-1, 2)
                lead = "" if f.read(1) == b"\n" else "\n"
        with open(args.list, "a") as f:
            f.write(lead + "".join(",".join(r) + "\n" for r in new))
    return paths


# --- 3. checkpoints -----------------------------------------------------------

def bitmaps(image):
    # -U: only reading, so a dry run can look at a running VM's disks
    info = json.loads(run(["qemu-img", "info", "-U", "--output=json", "-f", "qcow2", image]).stdout)
    return {b["name"]: b for b in info.get("format-specific", {}).get("data", {}).get("bitmaps", [])}


def disk_files(dom):
    """target -> image file of the domain's qcow2 disks."""
    xml = ET.fromstring(virsh("dumpxml", "--inactive", dom).stdout)
    out = {}
    for d in xml.findall("./devices/disk"):
        t, s, drv = d.find("target"), d.find("source"), d.find("driver")
        if t is None or s is None or drv is None or drv.get("type") != "qcow2":
            continue
        f = s.get("file") or s.get("dev")
        if f:
            out[t.get("dev")] = f
    return out


def ckpt_disks(xml):
    """(target, bitmap) of every disk a checkpoint tracks with a bitmap."""
    root = ET.fromstring(xml)
    return [(d.get("name"), d.get("bitmap") or root.findtext("name"))
            for d in root.findall("./disks/disk") if d.get("checkpoint", "bitmap") == "bitmap"]


def renamed(name):
    return NEW + name[len(OLD):] if name.startswith(OLD) else name


def rename_xml(xml):
    # the checkpoint's and its parent's <name>, and the disks' bitmap names;
    # the <domain> inside never holds these
    xml = re.sub(r"(<name>|bitmap=['\"])" + re.escape(OLD), r"\g<1>" + NEW, xml)
    return xml.replace("<description>openmediavault backup checkpoint</description>",
                       "<description>ThothNAS backup checkpoint</description>", 1)


def wait_off(dom, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if virsh("domstate", dom, check=False).stdout.strip() == "shut off":
            return True
        time.sleep(2)
    return False


def reset_domain(dom, names):
    """Drop the domain's backup checkpoints and bitmaps, so its next backup is full."""
    say(f"  {dom}: removing its backup checkpoints; its next backup will be a full one")
    for n in reversed(names):
        if n.startswith((OLD, NEW)):
            virsh("checkpoint-delete", dom, n, "--metadata", check=False)
    for f in set(disk_files(dom).values()):
        try:
            for b in bitmaps(f):
                if b.startswith((OLD, NEW)):
                    run(["qemu-img", "bitmap", "-f", "qcow2", "--remove", f, b], check=False)
        except Exception as e:
            say(f"  {dom}: couldn't read {f}: {e}")


def rename_domain(dom, names, running=False):
    """Rename a shut-off domain's omvbak checkpoints. Returns "done", "skipped",
    "broken" (a bitmap is missing or unusable) or "reset" (failed half way, reset)."""
    xmls = {n: virsh("checkpoint-dumpxml", dom, n).stdout for n in names}
    new_names = [renamed(n) for n in names]
    if len(set(new_names)) != len(names):
        say(f"  {dom}: has both {OLD}<date> and {NEW}<date> of the same date; left alone")
        return "skipped"
    files = disk_files(dom)

    # check every bitmap before changing anything
    plan = []
    for n in names:
        if not n.startswith(OLD):
            continue
        for target, bm in ckpt_disks(xmls[n]):
            f = files.get(target)
            if not f:
                say(f"  {dom}: checkpoint {n} tracks disk {target}, not a qcow2 disk of the VM now")
                return "broken"
            have = bitmaps(f)
            if bm not in have:
                say(f"  {dom}: bitmap {bm} is missing from {f}")
                return "broken"
            # a running VM always has its bitmaps in use (only seen in a dry run)
            if "in-use" in have[bm]["flags"] and not running:
                say(f"  {dom}: bitmap {bm} in {f} is marked in use (the VM didn't shut down cleanly)")
                return "broken"
            if bm.startswith(OLD):
                plan.append((f, bm, renamed(bm), have[bm]))

    for n in names:
        if n.startswith(OLD):
            change(f"rename {dom}'s checkpoint {n} -> {renamed(n)}")
    for f, old, new, b in plan:
        change(f"rename bitmap {old} -> {new} in {f}")
    if args.dry_run:
        return "done"

    tag = re.sub(r"[^\w.-]", "_", dom)
    for n, x in xmls.items():
        with open(os.path.join(backup_dir, f"checkpoint__{tag}__{n}.xml"), "w") as fh:
            fh.write(x)
    try:
        for f, old, new, b in plan:
            cmd = ["qemu-img", "bitmap", "-f", "qcow2", "--add", "-g", str(b["granularity"]), "--merge", old]
            if "auto" not in b["flags"]:
                cmd.append("--disable")
            run(cmd + [f, new])
            run(["qemu-img", "bitmap", "-f", "qcow2", "--remove", f, old])
        for n in reversed(names):
            virsh("checkpoint-delete", dom, n, "--metadata")
        for n in names:
            with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as fh:
                fh.write(rename_xml(xmls[n]))
            try:
                virsh("checkpoint-create", dom, fh.name, "--redefine")
            finally:
                os.unlink(fh.name)
        left = virsh("checkpoint-list", dom, "--name").stdout.split()
        if sorted(left) != sorted(new_names):
            raise RuntimeError(f"checkpoints afterwards: {left}")
    except Exception as e:
        say(f"  {dom}: FAILED: {e}")
        reset_domain(dom, names)
        return "reset"
    return "done"


def rename_checkpoints():
    """Returns the VMs whose checkpoints still have the old names."""
    say("== Checkpoints")
    kept = set()
    for dom in virsh("list", "--all", "--name").stdout.split():
        names = virsh("checkpoint-list", dom, "--name", "--topological", check=False).stdout.split()
        if not any(n.startswith(OLD) for n in names):
            continue
        state = virsh("domstate", dom).stdout.strip()
        started_by_us = False
        if state != "shut off":
            if not args.shutdown:
                say(f"  {dom}: {state}, skipped (shut it down first, or use --shutdown)")
                kept.add(dom)
                continue
            if args.dry_run:
                say(f"  [dry run] would shut down {dom} ({state}), and start it again after")
            else:
                say(f"  {dom}: shutting down (waiting up to {args.timeout}s)...")
                virsh("shutdown", dom, check=False)
                if not wait_off(dom, args.timeout):
                    say(f"  {dom}: didn't shut down, skipped")
                    kept.add(dom)
                    continue
                started_by_us = True
        try:
            r = rename_domain(dom, names, running=state != "shut off" and args.dry_run)
            if r == "broken":
                if args.reset_broken:
                    if change(f"remove {dom}'s backup checkpoints (its next backup will be a full one)"):
                        reset_domain(dom, names)
                    r = "reset"
                else:
                    say(f"  {dom}: left alone (--reset-broken removes its checkpoints instead)")
        except Exception as e:
            say(f"  {dom}: FAILED: {e}")
            r = "skipped"
        finally:
            if started_by_us:
                say(f"  {dom}: starting again")
                virsh("start", dom, check=False)
        if r not in ("done", "reset"):
            kept.add(dom)
    return kept


def rename_manifests(paths, kept):
    say("== Chain manifests")
    n = 0
    for p in sorted(paths):
        for m in sorted(glob.glob(os.path.join(glob.escape(p), "*", "*", "manifest"))):
            vm = os.path.basename(os.path.dirname(os.path.dirname(m)))
            if vm in kept:
                continue
            with open(m) as f:
                text = f.read()
            # TYPE|DATE|CHECKPOINT
            new = re.sub(r"(?m)^([^|\n]*\|[^|\n]*\|)" + re.escape(OLD), r"\g<1>" + NEW, text)
            if new != text:
                n += 1
                if change(f"rename the checkpoints in {m}"):
                    keep_copy(m)
                    with open(m, "w") as f:
                        f.write(new)
    if kept:
        say(f"  left alone, as their VMs' checkpoints weren't renamed: {', '.join(sorted(kept))}")
    if not n:
        say("  nothing to rename")


def main():
    global args, backup_dir
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    ap.add_argument("--shutdown", action="store_true",
                    help="shut down running VMs that have checkpoints to rename, and start them again after")
    ap.add_argument("--timeout", type=int, default=300, help="seconds to wait for a VM to shut down")
    ap.add_argument("--reset-broken", action="store_true",
                    help="when a VM's checkpoints can't be renamed (a bitmap missing or in use), remove "
                         "them so its next backup is a full one")
    ap.add_argument("--disable-omv-cron", action="store_true",
                    help="move /etc/cron.d/omv-backup-vm away so OMV's jobs stop running")
    ap.add_argument("--skip-jobs", action="store_true")
    ap.add_argument("--skip-list", action="store_true")
    ap.add_argument("--skip-checkpoints", action="store_true")
    ap.add_argument("--omv-config", default="/etc/openmediavault/config.xml")
    ap.add_argument("--omv-list", default="/etc/omv-backup-vm.list")
    ap.add_argument("--thothnas-dir", default="/opt/thothnas")
    ap.add_argument("--db", default="/etc/thothnas.db")
    ap.add_argument("--list", default="/etc/thothnas/backup-vm.list", help="ThothNAS's list of restore points")
    ap.add_argument("--connect", default="qemu:///system", help="libvirt URI")
    ap.add_argument("--backup-dir", default=f"/root/omv-kvm-migration-{time.strftime('%Y%m%d-%H%M%S')}",
                    help="where copies of changed files go")
    args = ap.parse_args()
    backup_dir = args.backup_dir
    if os.geteuid() != 0:
        say("Note: not running as root.")
    if not args.dry_run:
        os.makedirs(backup_dir, exist_ok=True)
        say(f"Copies of changed files go to {backup_dir}")

    paths = import_jobs() if not args.skip_jobs else [
        j["path"] for j in omv_jobs() if j.get("path")]
    if not args.skip_list:
        paths = import_list(paths)
    else:
        paths = {p.rstrip("/") for p in paths} | {r[1].rstrip("/") for r in read_list(args.omv_list)}
    if not args.skip_checkpoints:
        kept = rename_checkpoints()
        rename_manifests(paths, kept)
    say("Dry run: nothing changed." if args.dry_run else "Done.")


if __name__ == "__main__":
    main()
