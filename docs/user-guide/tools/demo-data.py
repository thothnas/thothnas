#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Fill a throwaway ThothNAS with a believable home setup for the user guide's
screenshots: a mirrored array, a ZFS pool, a btrfs archive disk, family users, shares, backups and so on.

Runs as root on the guide VM (docs/user-guide/tools/start-vm.sh), next to a copy
of tests/test_thothnas.py for its client. Never run it on a real NAS: it formats
the spare disks (serial tn-disk*).

    sudo python3 demo-data.py [step ...]      # no steps: all of them, in order

The connections and connections_off steps run only when named: shots.py runs
them around the Connections shot.
"""

import argparse
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_thothnas as T  # noqa: E402

PASSWORD = "Garden-Lamp-42"
FAMILY = [("alex", "Alex Morgan"), ("sam", "Sam Morgan"), ("jo", "Jo Morgan")]
STEPS = []


def step(fn):
    STEPS.append(fn)
    return fn


def on_request(fn):
    """A step left out of a run with no steps named."""
    fn.on_request = True
    return step(fn)


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{cmd}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def spares():
    """The VM's spare disks, by serial: tn-disk1 -> /dev/vdX."""
    out = {}
    for d in c.get("/filesystems/api/devices"):
        if d.get("type") == "disk" and str(d.get("serial") or "").startswith("tn-disk"):
            out[int(d["serial"][7:])] = f"/dev/{d['name']}"
    return out


def try_ok(method, path, data=None):
    """For steps run a second time: what exists already is left alone."""
    r = c.request(method, path, expect=None, json=data if data is not None else {})
    if r.status_code >= 400:
        print(f"   {method} {path}: {r.status_code} {r.text[:150].strip()}")
        return None
    res = r.json()
    if isinstance(res, dict) and res.get("task"):
        return c.task(res, timeout=1800, expect_rc=None)
    return res


def mounted(mp):
    return any(m.get("mountpoint") == mp for m in c.get("/filesystems/api/mounts"))


@step
def host():
    try_ok("PUT", "/network/api/host", {"hostname": "homenas", "domain": ""})


@step
def users():
    try_ok("POST", "/users/api/groups", {"name": "family"})
    for name, full in FAMILY:
        try_ok("POST", "/users/api/users", {"username": name, "full_name": full,
                                            "password": PASSWORD, "shell": "/bin/bash"})
        try_ok("POST", f"/users/api/users/{name}/groups", {"group": "family"})
    # alex runs the NAS, so they log in to ThothNAS too
    try_ok("POST", "/users/api/users/alex/groups", {"group": "thothnas"})


@step
def raid():
    d = spares()
    # A full first sync would fill the second sparse disk image (16 GB on the
    # host), and on empty disks it runs at disk speed; slowed to 100 KB/s before
    # the array exists, it shows as a new array syncing and writes little
    sh("echo 50 > /proc/sys/dev/raid/speed_limit_min; echo 100 > /proc/sys/dev/raid/speed_limit_max")
    if not any(a.get("name") == "data" for a in c.get("/mdadm/api/state")["arrays"]):
        try_ok("POST", "/mdadm/api/arrays", {"level": "1", "devices": [d[1], d[2]], "name": "data"})
    md = next(a for a in c.get("/mdadm/api/state")["arrays"] if a.get("name") == "data")["device"]
    if not mounted("/srv/data"):
        res = c.post("/filesystems/api/format", {"device": md, "fstype": "ext4", "label": "data", "force": True})
        assert res.get("success"), res
        try_ok("POST", "/filesystems/api/mount", {"device": md, "mountpoint": "/srv/data",
                                                  "fstype": "ext4", "boot": True})


@step
def zfs():
    """A mirrored pool with media, photos and an encrypted private dataset, hourly snapshots of the photos and a monthly scrub."""
    d = spares()
    if not any(p.get("name") == "tank" for p in c.get("/zfs/api/pools")):
        try_ok("POST", "/zfs/api/pools", {"name": "tank", "devices": [d[3], d[4]], "topology": "mirror",
                                          "compression": "zstd"})
    have = {x["name"] for x in c.get("/zfs/api/datasets")}
    for name, rs in (("media", "1M"), ("photos", "")):
        if f"tank/{name}" not in have:
            try_ok("POST", "/zfs/api/datasets", {"parent": "tank", "name": name, "recordsize": rs})
    if "tank/private" not in have:
        try_ok("POST", "/zfs/api/datasets", {"parent": "tank", "name": "private", "encrypt": True,
                                             "passphrase": PASSWORD})
    if not c.get("/zfs/api/snapshots?dataset=tank/photos"):
        try_ok("POST", "/zfs/api/snapshots", {"dataset": "tank/photos", "name": "before-cleanup"})
    if not c.get("/zfs/api/jobs/zfs-snapshot"):
        try_ok("POST", "/zfs/api/jobs/zfs-snapshot", {"dataset": "tank/photos", "prefix": "hourly", "retention": 24,
                                                      "cron": "0 * * * *", "comment": "Undo for photos"})
        job = c.get("/zfs/api/jobs/zfs-snapshot")[0]
        for _ in range(3):
            try_ok("POST", f"/zfs/api/jobs/zfs-snapshot/{job['id']}/run")
            time.sleep(1.1)
    if not c.get("/zfs/api/jobs/zfs-scrub"):
        try_ok("POST", "/zfs/api/jobs/zfs-scrub", {"pool": "tank", "cron": "0 3 1 * *", "email": "onerror"})


@step
def btrfs():
    """An archive disk on the seventh disk: subvolumes, hourly snapshots of one, a scrub
    and a balance job. Needs a VM with seven spare disks (start-vm.sh's default)."""
    d = spares()
    if 7 not in d:
        print("   skipped: needs a seventh spare disk")
        return
    if not mounted("/srv/archive"):
        res = c.post("/filesystems/api/format", {"device": d[7], "fstype": "btrfs", "label": "archive", "force": True})
        assert res.get("success"), res
        try_ok("POST", "/filesystems/api/mount", {"device": d[7], "mountpoint": "/srv/archive",
                                                  "fstype": "btrfs", "boot": True})
        try_ok("POST", "/filesystems/api/fstab/apply")
    fs = next(f for f in c.get("/btrfs/api/filesystems") if f["mountpoint"] == "/srv/archive")
    uuid = fs["uuid"]
    for name in ("projects", "music"):
        try_ok("POST", f"/btrfs/api/fs/{uuid}/subvolumes", {"name": name, "compression": "zstd"})
    sh("mkdir -p /srv/archive/projects/garden-plan && "
       "head -c 400000 /dev/urandom > /srv/archive/projects/garden-plan/layout.png")
    if not c.get("/btrfs/api/jobs/btrfs-snapshot"):
        try_ok("POST", "/btrfs/api/jobs/btrfs-snapshot", {"subvolume": "/srv/archive/projects", "prefix": "hourly",
                                                          "retention": 24, "min_free": 10, "cron": "0 * * * *"})
        job = c.get("/btrfs/api/jobs/btrfs-snapshot")[0]
        for _ in range(3):
            try_ok("POST", f"/btrfs/api/jobs/btrfs-snapshot/{job['id']}/run")
            time.sleep(1.1)
    if not c.get("/btrfs/api/jobs/btrfs-scrub"):
        try_ok("POST", "/btrfs/api/jobs/btrfs-scrub", {"fs_uuid": uuid, "cron": "0 3 1 * *", "email": "onerror"})
    if not c.get("/btrfs/api/jobs/btrfs-balance"):
        try_ok("POST", "/btrfs/api/jobs/btrfs-balance", {"fs_uuid": uuid, "dusage": 50, "musage": 30,
                                                         "cron": "0 4 * * 0", "email": "onerror"})


@step
def lvm():
    """A backup disk: one volume group on the sixth disk, mounted at /srv/backup."""
    d = spares()
    if not any(v.get("vg_name") == "backupvg" for v in c.get("/lvm/api/state")["vgs"]):
        try_ok("POST", "/lvm/api/vgs", {"name": "backupvg", "devices": [d[6]]})
        try_ok("POST", "/lvm/api/lvs", {"vg": "backupvg", "name": "backups", "size": "12G"})
    if not mounted("/srv/backup"):
        dev = "/dev/backupvg/backups"
        res = c.post("/filesystems/api/format", {"device": dev, "fstype": "ext4", "label": "backup", "force": True})
        assert res.get("success"), res
        try_ok("POST", "/filesystems/api/mount", {"device": dev, "mountpoint": "/srv/backup",
                                                  "fstype": "ext4", "boot": True})
    # Mounting at boot only adds fstab entries; Apply writes them to /etc/fstab
    try_ok("POST", "/filesystems/api/fstab/apply")


@step
def luks():
    """An encrypted disk for private papers, left unlocked and mounted."""
    dev = spares()[5]
    form = lambda path, data: c.json("POST", path, data={"device": dev, **data}, expect=None)
    if not any(x["device"] == dev for x in c.get("/luks/api/containers")["containers"]):
        c.task(form("/luks/api/create", {"label": "private", "passphrase": PASSWORD}))
    cont = next(x for x in c.get("/luks/api/containers")["containers"] if x["device"] == dev)
    if not cont["unlocked"]:
        c.task(form("/luks/api/unlock", {"passphrase": PASSWORD}))
    mapper = next(x for x in c.get("/luks/api/containers")["containers"] if x["device"] == dev)["decrypted"]
    if not mounted("/srv/private"):
        res = c.post("/filesystems/api/format", {"device": mapper, "fstype": "ext4", "label": "private", "force": True})
        assert res.get("success"), res
        try_ok("POST", "/filesystems/api/mount", {"device": mapper, "mountpoint": "/srv/private",
                                                  "fstype": "ext4", "boot": False})


@step
def files():
    """Folders and small files, so shares and the file browser have something in them."""
    sh("""set -e
mkdir -p /srv/data/Documents/Taxes /srv/data/Documents/School /srv/data/Backups /srv/data/Public
mkdir -p /tank/media/Movies /tank/media/Music /tank/media/TV /tank/photos/2025 /tank/photos/2026
for f in Taxes/2025-return.pdf:184320 School/reading-list.txt:2048 house-insurance.pdf:96256 recipes.txt:6144; do
  head -c "${f#*:}" /dev/urandom > "/srv/data/Documents/${f%:*}"; done
for f in "Holiday 2025.mkv" "Birthday party.mp4"; do head -c 2000000 /dev/urandom > "/tank/media/Movies/$f"; done
for i in $(seq -w 1 24); do head -c 300000 /dev/urandom > /tank/photos/2026/IMG_10$i.jpg; done
for i in $(seq -w 1 12); do head -c 300000 /dev/urandom > /tank/photos/2025/IMG_09$i.jpg; done
echo "Welcome to the family NAS" > /srv/data/Public/README.txt
chgrp -R family /srv/data/Documents /tank/photos /tank/media
chmod -R g+rwX /srv/data/Documents /tank/photos /tank/media
chmod 777 /srv/data/Public
""")


@step
def bcachefs():
    """A compressed scratch filesystem on the eighth disk, with a subvolume and a
    snapshot. Needs a VM started with --backports-kernel --disks 8."""
    d = spares()
    if 8 not in d or c.request("GET", "/bcachefs/api/state", expect=None).status_code != 200:
        print("   skipped: needs the bcachefs feature and an eighth spare disk")
        return
    if not c.get("/bcachefs/api/state")["filesystems"]:
        c.task(c.post("/bcachefs/api/create", {"label": "scratch", "devices": [d[8]], "compression": "zstd",
                                               "mount": True, "boot": True}), timeout=600, expect_rc=None)
    fs = c.get("/bcachefs/api/state")["filesystems"][0]
    try_ok("POST", f"/bcachefs/api/fs/{fs['uuid']}/subvolumes", {"name": "projects"})
    sh(f"mkdir -p {fs['mountpoint']}/projects/garden-plan && "
       f"head -c 400000 /dev/urandom > {fs['mountpoint']}/projects/garden-plan/layout.png")
    try_ok("POST", f"/bcachefs/api/fs/{fs['uuid']}/snapshot", {"path": f"{fs['mountpoint']}/projects",
                                                               "readonly": True})


@step
def address():
    """A home-network address, so pages show smb://192.168.1.50/... and not the VM's NAT one.
    Not kept over a reboot; the screenshots browse to it."""
    nic = sh("ip route show default | awk '{print $5; exit}'").strip()
    if "192.168.1.50/" not in sh(f"ip -4 addr show dev {nic}"):
        sh(f"ip addr add 192.168.1.50/24 dev {nic}")


@step
def samba():
    st = c.get("/samba/api/state")
    if not st.get("active"):
        c.task(c.put("/samba/api/settings", dict(st["settings"], enabled=True, description="Morgan family NAS")),
               expect_rc=None)
    have = {s["name"] for s in c.get("/samba/api/state")["shares"]}
    shares = [
        {"name": "Documents", "path": "/srv/data/Documents", "users_rw": "@family", "recycle": True,
         "comment": "Family paperwork"},
        {"name": "Photos", "path": "/tank/photos", "users_rw": "@family", "recycle": True,
         "previous_versions": True, "comment": "Family photos"},
        {"name": "Media", "path": "/tank/media", "readonly": True, "comment": "Movies, music and TV"},
        {"name": "Public", "path": "/srv/data/Public", "guest": "allow", "comment": "Anyone at home"},
    ]
    for s in shares:
        if s["name"] not in have:
            try_ok("POST", "/samba/api/shares", dict(s, enabled=True, browseable=True))


@step
def nfs():
    if not any(e["path"] == "/tank/media" for e in c.get("/nfs/api/exports")):
        try_ok("POST", "/nfs/api/exports", {"path": "/tank/media", "comment": "Media for the TV box"})
    eid = next(e["id"] for e in c.get("/nfs/api/exports") if e["path"] == "/tank/media")
    try_ok("POST", f"/nfs/api/exports/{eid}/clients", {"host": "192.168.1.0/24", "options": "ro,sync,no_subtree_check"})


def _named(items, name):
    return next((x for x in items if x.get("name") == name), None)


@step
def borg():
    if not _named(c.get("/borgbackup/api/repos"), "documents"):
        try_ok("POST", "/borgbackup/api/repos", {"name": "documents", "path": "/srv/backup/borg",
                                                 "encryption": "repokey-blake2", "passphrase": PASSWORD})
    rid = _named(c.get("/borgbackup/api/repos"), "documents")["id"]
    if not _named(c.get("/borgbackup/api/repos"), "documents")["initialized"]:
        c.task(c.post(f"/borgbackup/api/repos/{rid}/init", {}), timeout=300)
    if not _named(c.get("/borgbackup/api/archives"), "documents-nightly"):
        try_ok("POST", "/borgbackup/api/archives", {"name": "documents-nightly", "repo_id": rid,
                                                    "paths": "/srv/data/Documents", "prune_daily": 7,
                                                    "prune_weekly": 4, "prune_monthly": 6, "cron": "30 2 * * *"})
    aid = _named(c.get("/borgbackup/api/archives"), "documents-nightly")["id"]
    for _ in range(2):
        c.task(c.post(f"/borgbackup/api/archives/{aid}/run", {}), timeout=600)
        time.sleep(2)


@step
def restic():
    if not _named(c.get("/restic/api/state")["repos"], "photos"):
        c.task(c.post("/restic/api/repos", {"name": "photos", "type": "local", "location": "/srv/backup/restic",
                                            "passphrase": PASSWORD, "keep_daily": 7, "keep_weekly": 4}), expect_rc=None)
    repo = _named(c.get("/restic/api/state")["repos"], "photos")
    if not _named(c.get("/restic/api/state")["jobs"], "photos-nightly"):
        try_ok("POST", "/restic/api/jobs", {"name": "photos-nightly", "repo_id": repo["id"], "paths": "/tank/photos",
                                            "enabled": True, "cron": "0 3 * * *"})
    job = _named(c.get("/restic/api/state")["jobs"], "photos-nightly")
    # Two snapshots with new photos between them, so Compare has something to show
    if not c.get(f"/restic/api/repos/{repo['id']}/snapshots"):
        c.task(c.post(f"/restic/api/jobs/{job['id']}/run"), expect_rc=None)
    if len(c.get(f"/restic/api/repos/{repo['id']}/snapshots")) < 2:
        sh("for i in 25 26 27; do head -c 300000 /dev/urandom > /tank/photos/2026/IMG_10$i.jpg; done;"
           " chgrp family /tank/photos/2026/IMG_102[5-7].jpg")
        c.task(c.post(f"/restic/api/jobs/{job['id']}/run"), expect_rc=None)


@step
def rsnapshot():
    if not _named(c.get("/rsnapshot/api/state")["jobs"], "documents"):
        sh("mkdir -p /srv/backup/snapshots")
        try_ok("POST", "/rsnapshot/api/jobs", {"name": "documents", "source": "/srv/data/Documents",
                                               "dest": "/srv/backup/snapshots", "daily": 7, "weekly": 4,
                                               "monthly": 3, "enabled": True})
    job = _named(c.get("/rsnapshot/api/state")["jobs"], "documents")
    c.task(c.post(f"/rsnapshot/api/jobs/{job['id']}/run", {"level": "daily"}), expect_rc=None)


@step
def rsync():
    if not _named(c.get("/rsync/api/state")["jobs"], "public-copy"):
        sh("mkdir -p /srv/backup/public-copy")
        try_ok("POST", "/rsync/api/jobs", {"name": "public-copy", "source": "/srv/data/Public/",
                                           "dest": "/srv/backup/public-copy/", "delete_missing": True,
                                           "cron": "0 4 * * *", "email": "never"})
    job = _named(c.get("/rsync/api/state")["jobs"], "public-copy")
    c.task(c.post(f"/rsync/api/jobs/{job['id']}/run", {}), expect_rc=None)


@step
def scripts():
    body = "#!/bin/sh\n# Report how full each disk is\ndf -h /srv/data /tank /srv/backup\n"
    if not _named(c.get("/scripts/api/scripts"), "disk-space-report"):
        try_ok("POST", "/scripts/api/scripts", {"name": "disk-space-report", "body": body,
                                                "description": "Shows how full each disk is"})
    sid = _named(c.get("/scripts/api/scripts"), "disk-space-report")["id"]
    if not _named(c.get("/scripts/api/jobs"), "weekly disk report"):
        try_ok("POST", "/scripts/api/jobs", {"name": "weekly disk report", "script_id": sid,
                                             "cron": "0 8 * * 1", "enabled": True})
    jid = _named(c.get("/scripts/api/jobs"), "weekly disk report")["id"]
    c.post(f"/scripts/api/jobs/{jid}/run")
    # A few entries for Command History
    if not c.get("/scripts/api/history"):
        for cmd in ("df -h /srv/data", "systemctl status smbd --no-pager", "ls /srv/data/photos | wc -l"):
            c.post("/scripts/api/command", {"command": cmd})


def service_on(url, **changes):
    st = c.get(f"{url}/state")
    if not st.get("active"):
        try_ok("PUT", f"{url}/settings", dict(st["settings"], enabled=True, **changes))


@step
def sharing():
    service_on("/sftp/api", port=2222, password=True)
    for path, name in (("/srv/data/Documents", "documents"), ("/tank/photos", "photos")):
        if not any(s["username"] == "alex" and s["name"] == name for s in c.get("/sftp/api/state")["shares"]):
            try_ok("POST", "/sftp/api/shares", {"username": "alex", "path": path, "name": name})
    service_on("/minidlna/api")
    for path, mtype in (("/tank/media/Movies", "V"), ("/tank/media/Music", "A"), ("/tank/photos", "P")):
        if not any(s["path"] == path for s in c.get("/minidlna/api/state")["shares"]):
            try_ok("POST", "/minidlna/api/shares", {"path": path, "mtype": mtype})
    try_ok("POST", "/minidlna/api/rescan")
    service_on("/tftp/api")

    service_on("/tgt/api")
    img = "/srv/data/iscsi/desktop-games.img"
    if not any(i["path"] == img for i in c.get("/tgt/api/state")["images"]):
        sh("mkdir -p /srv/data/iscsi")
        try_ok("POST", "/tgt/api/images", {"path": img, "size_gb": 2})
    st = c.get("/tgt/api/state")
    if not st["targets"]:
        try_ok("POST", "/tgt/api/targets", {"name": "desktop-games", "iqn": f"{st['iqn_prefix']}:desktop-games",
                                            "backing": img})

    service_on("/nvmet/api", auto_associate=False)
    st = c.get("/nvmet/api/state")
    if not st["ports"]:
        try_ok("POST", "/nvmet/api/ports", {"addr": "0.0.0.0", "port": 4420})
    if not st["subsystems"]:
        sh("mkdir -p /srv/data/nvme && truncate -s 4G /srv/data/nvme/scratch.img")
        port = c.get("/nvmet/api/state")["ports"][0]
        try_ok("POST", "/nvmet/api/subsystems", {"nqn": f"{st['nqn_prefix']}:scratch",
                                                 "namespaces": [{"path": "/srv/data/nvme/scratch.img"}],
                                                 "allow_any": True, "ports": [port["id"]]})

    st = c.get("/sharelinks/api/state")
    if str(st["settings"].get("enabled")) not in ("1", "True"):
        try_ok("PUT", "/sharelinks/api/settings", dict(st["settings"], enabled=True, port=8095, tls="none"))
    have = {l.get("comment") for l in st.get("links", [])}
    if "For grandma" not in have:
        try_ok("POST", "/sharelinks/api/links", {"path": "/srv/data/Public", "comment": "For grandma"})
    if "Recipes for Pat" not in have:
        try_ok("POST", "/sharelinks/api/links", {"path": "/srv/data/Documents/recipes.txt", "comment": "Recipes for Pat",
                                                 "password": "cake-123456", "maxdownloads": 3})


STACKS = {
    "uptime-kuma": ("Checks that the family's websites are up",
                    "services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n"
                    "    ports:\n      - \"3001:3001\"\n    volumes:\n      - /srv/data/appdata/uptime-kuma:/app/data\n"),
    "photo-gallery": ("A simple web page of the photos folder",
                      "services:\n  web:\n    image: nginx:alpine\n    restart: unless-stopped\n"
                      "    ports:\n      - \"8080:80\"\n    volumes:\n      - /tank/photos:/usr/share/nginx/html:ro\n"),
}


@step
def compose():
    for name, (desc, body) in STACKS.items():
        if not _named(c.get("/compose/api/files"), name):
            try_ok("POST", "/compose/api/files", {"name": name, "path": f"/srv/data/compose/{name}",
                                                  "description": desc})
            row = _named(c.get("/compose/api/files"), name)
            try_ok("PUT", f"/compose/api/files/{row['id']}/content", {"content": body})
        row = _named(c.get("/compose/api/files"), name)
        sh(f"mkdir -p /srv/data/appdata/{name}")
        c.task(c.post(f"/compose/api/files/{row['id']}/command", {"command": "up"}), timeout=900, expect_rc=None)


@step
def kvm():
    if not _named(c.get("/kvm/api/pools"), "vms"):
        sh("mkdir -p /srv/data/vms")
        try_ok("POST", "/kvm/api/pools", {"name": "vms", "type": "dir", "path": "/srv/data/vms"})
    # libvirt's NAT network doesn't start by itself until it is set to autostart
    for cmd in ("start", "autostart"):
        try_ok("POST", "/kvm/api/networks/default/command", {"command": cmd})
    variant = next((o["id"] for o in c.get("/kvm/api/oslist") if o["id"].startswith("debian1")), None)
    for name, mem, start in (("home-assistant", 1024, True), ("windows-test", 2048, False)):
        if name not in c.get("/kvm/api/vmnames"):
            try_ok("POST", "/kvm/api/vms", {"name": name, "vcpus": 2, "memory": mem, "memory_unit": "MiB",
                                            "disk_pool": "vms", "disk_size": 4, "network": "default",
                                            "graphics": "vnc", "cpu_mode": "host-model", "os": variant})
        if start:
            try_ok("POST", f"/kvm/api/vms/{name}/command", {"command": "start"})


@step
def microvm():
    st = c.get("/microvm/api/state")
    if not st["settings"]["storage"]:
        sh("mkdir -p /srv/data/microvm")
        try_ok("PUT", "/microvm/api/settings", {"storage": "/srv/data/microvm"})
    if not _named(st["networks"], "mvnet"):
        try_ok("POST", "/microvm/api/networks", {"name": "mvnet", "type": "nat", "subnet": "172.31.250.0/24",
                                                 "dhcp": True})
    if not st["images"]:
        entry = next(i for i, e in enumerate(st["catalog"]) if e["arch"] == st["arch"])
        c.task(c.post("/microvm/api/images", {"catalog": entry}), timeout=1800)
    st = c.get("/microvm/api/state")
    if not _named(st["vms"], "pihole"):
        try_ok("POST", "/microvm/api/vms", {"name": "pihole", "image_ref": st["images"][0]["ref"],
                                            "network": "mvnet", "memory_mib": 256, "notes": "Ad blocker for the house"})
    vm = _named(c.get("/microvm/api/state")["vms"], "pihole")
    if st["kvm"] and vm["state"] != "running":
        try_ok("POST", f"/microvm/api/vms/{vm['id']}/start")


@step
def clamav():
    if not c.get("/clamav/api/state").get("jobs"):
        try_ok("POST", "/clamav/api/jobs", {"path": "/srv/data/Public", "cron": "0 1 * * 0", "action": "quarantine",
                                            "comment": "Weekly scan of the Public share"})
    st = c.get("/clamav/api/state")
    if not st.get("active"):
        sh("mkdir -p /srv/data/quarantine")
        try_ok("PUT", "/clamav/api/settings", dict(st["settings"], enabled=True, quarantine="/srv/data/quarantine"))
    for job in c.get("/clamav/api/state")["jobs"]:
        try_ok("POST", f"/clamav/api/jobs/{job['id']}/run")


@step
def wireguard():
    if not c.get("/wireguard/api/tunnels"):
        try_ok("POST", "/wireguard/api/tunnels", {"name": "home", "interface": "wg0", "address": "10.8.0.1/24",
                                                  "listen_port": 51820, "enabled": True})
    tid = c.get("/wireguard/api/tunnels")[0]["id"]
    try_ok("POST", f"/wireguard/api/tunnels/{tid}/apply")      # config, and start at boot
    if not c.get("/wireguard/api/tunnels")[0].get("active"):
        try_ok("POST", f"/wireguard/api/tunnels/{tid}/command", {"command": "up"})
    have = {x["name"] for x in c.get(f"/wireguard/api/clients?tunnel_id={tid}")}
    for i, name in enumerate(("alex-phone", "sam-laptop"), 2):
        if name not in have:
            try_ok("POST", "/wireguard/api/clients", {"name": name, "tunnel_id": tid, "address": f"10.8.0.{i}/32",
                                                      "endpoint": "myhome.example.net:51820"})


@step
def network_extras():
    service_on("/iperf3/api") if c.request("GET", "/iperf3/api/state", expect=None).ok else None
    if not c.get("/tempmon/api/sensors"):
        try_ok("POST", "/tempmon/api/sensors", {"name": "Case", "script": "echo 34500", "divisor": 1000, "unit": "C"})
    if not c.get("/mergerfs/api/pools"):
        sh("mkdir -p /srv/data/archive /srv/backup/archive")
        try_ok("POST", "/mergerfs/api/pools", {"name": "archive", "paths": "/srv/data/archive:/srv/backup/archive",
                                               "mountpoint": "/srv/mergerfs/archive", "enabled": True})
    pool = c.get("/mergerfs/api/pools")[0]
    if pool["mountpoint"] == "/srv/archive":
        # Older demos put it on the btrfs disk's mount point, which it hid after a reboot
        try_ok("PUT", f"/mergerfs/api/pools/{pool['id']}", {**pool, "mountpoint": "/srv/mergerfs/archive"})
        # Stopping the pool's old unit unmounted the btrfs disk too; systemd must
        # read the fstab one again or it undoes a plain mount
        sh("systemctl daemon-reload && systemctl start srv-archive.mount", check=False)
        pool = c.get("/mergerfs/api/pools")[0]
    if not mounted(pool["mountpoint"]):
        try_ok("POST", f"/mergerfs/api/pools/{pool['id']}/mount")
    if not c.get("/snapraid/api/state")["arrays"]:
        # Only defined, never synced: its parity would need a disk of its own
        aid = c.ok("POST", "/snapraid/api/arrays", {"name": "media"})["id"]
        for name, path, kind in (("d1", "/srv/data", "data"), ("d2", "/srv/private", "data"),
                                 ("p1", "/srv/backup", "parity")):
            try_ok("POST", f"/snapraid/api/arrays/{aid}/drives", {"name": name, "path": path, kind: True,
                                                                  "content": True})
        try_ok("PUT", f"/snapraid/api/arrays/{aid}", {"cron": "0 3 * * *", "enabled": True,
                                                      "aio": {"scrub_percent": 8}})
    if not c.get("/remotemount/api/mounts"):
        c.task(c.post("/remotemount/api/mounts", {"name": "old-nas", "type": "cifs", "server": "192.168.1.20",
                                                  "share": "music", "username": "alex", "password": PASSWORD,
                                                  "options": "vers=3.0,nofail", "enabled": False}), expect_rc=None)


@step
def system():
    # A UPS: the dummy driver stands in for one on USB
    sh("printf 'ups.status: OL\\nbattery.charge: 100\\nbattery.runtime: 2400\\nups.load: 18\\n"
       "ups.model: Back-UPS 950\\nups.mfr: APC\\n' > /etc/nut/demo.dev && chgrp nut /etc/nut/demo.dev")
    st = c.get("/nut/api/state")
    if not st["settings"].get("enabled") or st["settings"].get("enabled") == "0":
        c.task(c.put("/nut/api/settings", dict(st["settings"], enabled=True, mode="netserver", upsname="ups",
                                               driver="driver = dummy-ups\nport = demo.dev", desc="Office UPS",
                                               remote_user="monuser", remote_password="Ups-" + PASSWORD,
                                               shutdown_mode="onbatt", shutdown_timer=300)), expect_rc=None)
    st = c.get("/notifications/api/state")
    if not st["channels"]:
        try_ok("POST", "/notifications/api/channels", {"kind": "email", "name": "Alex's email", "config": {
            "to": "alex@example.com", "host": "smtp.example.com", "port": 587, "security": "starttls",
            "sender": "homenas@example.com"}})
        try_ok("POST", "/notifications/api/channels", {"kind": "ntfy", "name": "Phone (ntfy)", "level": "warning",
                                                       "config": {"topic": "morgan-family-nas"}})
    if c.get("/configbackup/api/schedule").get("enabled") != "1":
        sh("mkdir -p /srv/backup/config")
        try_ok("PUT", "/configbackup/api/schedule", {"enabled": True, "folder": "/srv/backup/config",
                                                     "cron": "0 5 * * 0", "keep": 8, "passphrase": PASSWORD,
                                                     "luks_keys": False})
        try_ok("POST", "/configbackup/api/schedule/run")


@step
def fail2ban():
    st = c.get("/fail2ban/api/state")
    if str(st["settings"].get("enabled")) not in ("1", "True"):
        try_ok("PUT", "/fail2ban/api/settings", dict(st["settings"], enabled=True, email=True,
                                                     ignoreip="127.0.0.1/8 ::1 192.168.1.0/24"))


@step
def firewall():
    st = c.get("/firewall/api/state")
    keep = {k: st["settings"][k] for k in ("ping", "block", "lan_extra", "log")}
    if st["settings"]["enabled"] != "1":
        c.task(c.put("/firewall/api/settings", {**keep, "enabled": True}))
        c.ok("POST", "/firewall/api/confirm")
    if not st.get("rules"):
        c.task(c.post("/firewall/api/rules", {"name": "Minecraft server", "ports": "25565", "proto": "tcp",
                                              "source": "lan"}), expect_rc=None)
        c.ok("POST", "/firewall/api/confirm")


@step
def tidy():
    """Last: clear what setting up left on the Errors page, and leave one believable
    failure there instead (a copy to an old NAS that's switched off)."""
    c.delete("/errors/api/errors")
    if not _named(c.get("/rsync/api/state")["jobs"], "music-to-old-nas"):
        try_ok("POST", "/rsync/api/jobs", {"name": "music-to-old-nas", "mode": "push", "source": "/tank/media/Music/",
                                           "dest": "alex@192.168.1.20:/backup/music/", "cron": "0 5 * * 6",
                                           "email": "onerror"})
    job = _named(c.get("/rsync/api/state")["jobs"], "music-to-old-nas")
    c.task(c.post(f"/rsync/api/jobs/{job['id']}/run", {}), timeout=300, expect_rc=None)


def _db(sql, *args):
    """Results a page shows that only time would make (a speed test's numbers,
    a name's last update), written straight into the database."""
    import sqlite3
    with sqlite3.connect("/etc/thothnas.db") as conn:
        conn.execute(sql, args)


@step
def newer_sections():
    """Dynamic DNS, Power schedule, Disk speed, roles, S3 storage and an API token.
    After tidy: none of it leaves anything on the Errors page."""
    now = int(time.time())
    # Dynamic DNS: a name updated a while ago; next_try a month away, so the VM
    # never asks DuckDNS (the token is made up)
    if not any(h["hostname"] == "morgans.duckdns.org" for h in c.get("/ddns/api/state")["hosts"]):
        try_ok("POST", "/ddns/api/hosts", {"provider": "duckdns", "hostname": "morgans.duckdns.org",
                                           "secret": "8f1e2d3c-4b5a-6978-8f9e-0a1b2c3d4e5f", "ipv4": True,
                                           "ipv6": "interface", "comment": "For WireGuard from outside"})
    _db("UPDATE ddns_hosts SET last_ip4 = '203.0.113.24', last_ip6 = '2001:db8:4f2a::50', last_result = 'OK', "
        "last_run = datetime('now', 'localtime', '-2 hours'), last_ok = ?, next_try = ? "
        "WHERE hostname = 'morgans.duckdns.org'", now - 7200, now + 30 * 86400)
    # Power schedule: saved turned off, so the guide VM never powers itself down.
    # 00:30 Monday to Friday: the nights before school days, on again at 07:00
    ps = c.get("/powersched/api/state")
    sched = {"action": "poweroff", "off_time": "00:30", "off_days": "12345",
             "on_time": "07:00" if ps["rtc"]["wakealarm"] else "", "on_days": "12345", "wait_busy": 60,
             "enabled": False, "comment": "Weeknights; on in time for the school run"}
    old = next((s for s in ps["schedules"] if s["comment"] == sched["comment"]), None)
    if old:
        try_ok("PUT", f"/powersched/api/schedules/{old['id']}", sched)
    elif not ps["schedules"]:
        try_ok("POST", "/powersched/api/schedules", sched)
    # Disk speed: three earlier tests to compare
    if not c.get("/diskbench/api/state")["history"]:
        import json
        for when, target, kind, desc, size, cached, r in (
                ("-9 days", "/srv/data", "folder", "", 1024, 0, (182.4, 176.9, 1.1, 0.9, 285, 231)),
                ("-9 days", "/tank", "folder", "", 1024, 1, (214.7, 198.3, 3.6, 2.9, 920, 742)),
                ("-2 days", "/dev/sda", "disk", "Samsung SSD 870 EVO · 500 GB", None, 0, (548.2, 0, 41.3, 0, 10085, 0))):
            res = {"seqread": {"mbps": r[0], "iops": round(r[0]), "latency_ms": 7.9},
                   "randread": {"mbps": r[2], "iops": r[4], "latency_ms": 3.5}}
            if kind == "folder":
                res["seqwrite"] = {"mbps": r[1], "iops": round(r[1]), "latency_ms": 8.4}
                res["randwrite"] = {"mbps": r[3], "iops": r[5], "latency_ms": 4.3}
            _db("INSERT INTO diskbench_results (created, target, kind, description, size_mb, seconds, cached, results) "
                f"VALUES (datetime('now', 'localtime', '{when}'), ?, ?, ?, ?, 15, ?, ?)",
                target, kind, desc, size, cached, json.dumps(res))
    # Roles: Sam looks after the backups
    try_ok("POST", "/users/api/groups", {"name": "helpers"})
    try_ok("POST", "/users/api/users/sam/groups", {"group": "helpers"})
    st = c.get("/roles/api/state")
    op = _named(st["roles"], "Backup operator")
    if op and "helpers" not in op["groups"]:
        try_ok("PUT", f"/roles/api/roles/{op['id']}", {"name": op["name"], "description": op["description"],
                                                       "groups": op["groups"] + ["helpers"], "grants": op["grants"]})
    # S3 storage: a bucket for Alex's laptop backups
    s3 = c.get("/s3/api/state")
    if s3["settings"]["enabled"] != "1":
        sh("mkdir -p /tank/s3")
        try_ok("PUT", "/s3/api/settings", {"enabled": True, "folder": "/tank/s3", "port": 7070, "region": "us-east-1"})
    if not any(u["access_key"] == "alexlaptop" for u in c.get("/s3/api/state")["users"]):
        try_ok("POST", "/s3/api/users", {"access_key": "alexlaptop", "role": "user", "account": "alex",
                                         "comment": "Kopia on Alex's laptop"})
    if not any(b["name"] == "laptop-backups" for b in c.get("/s3/api/state")["buckets"]):
        try_ok("POST", "/s3/api/buckets", {"name": "laptop-backups", "owner": "alexlaptop"})
    # API tokens: Home Assistant reads the NAS's state
    if not _named(c.get("/apitokens/api/tokens")["tokens"], "Home Assistant"):
        try_ok("POST", "/apitokens/api/tokens", {"name": "Home Assistant", "scope": "read", "days": 365,
                                                 "password": PASSWORD})


# The demo's devices, told apart from anything else by their names in ps. The
# patterns' brackets keep pgrep and pkill from matching the shell they run in
HOLD, HOLD_RE = "tn-demo-hold", "[t]n-demo-hold"
SMB_RE = "[s]mbclient //192.168.1.50/"
TV_BOX = "/mnt/tv-box"


@on_request
def connections():
    """Devices using the shares, for the Connections shot: the NAS mounts its own
    NFS export and opens Samba shares, through 192.168.1.50 so the rows show a
    home address. Not for the other shots: the mount would show on Filesystems.
    Undone by connections_off or a reboot."""
    address()
    sh("command -v smbclient >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q smbclient >/dev/null")
    for name in ("alex", "jo"):
        try_ok("PUT", f"/samba/api/users/{name}/password", {"password": PASSWORD})
    if sh(f"findmnt -n {TV_BOX}", check=False).strip() == "":
        sh(f"mkdir -p {TV_BOX} && mount -t nfs -o ro,vers=4.2 192.168.1.50:/tank/media {TV_BOX}")
    if sh(f"pgrep -f '{HOLD_RE}'", check=False).strip():
        return
    # Each stays connected while its stdin stays open; a film playing on the TV box
    # is a file held open over NFS
    hold = f"bash -c 'exec -a {HOLD} sleep 86400'"
    for cmd in (f"exec 3< '{TV_BOX}/Movies/Holiday 2025.mkv'; exec -a {HOLD} sleep 86400",
                f"{hold} | smbclient //192.168.1.50/Photos -U alex%{PASSWORD} --client-protection=encrypt",
                f"{hold} | smbclient //192.168.1.50/Documents -U jo%{PASSWORD}",
                f"{hold} | smbclient //192.168.1.50/Public -N"):
        subprocess.run(["setsid", "-f", "bash", "-c", cmd], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    time.sleep(3)


@on_request
def connections_off():
    sh(f"pkill -f '{HOLD_RE}'; pkill -f '{SMB_RE}'; sleep 1; "
       f"! findmnt -n {TV_BOX} >/dev/null || umount {TV_BOX} || umount -l {TV_BOX}", check=False)


def main():
    global c
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("steps", nargs="*", help=f"steps to run: {', '.join(f.__name__ for f in STEPS)}")
    ap.add_argument("--url", default="http://127.0.0.1:5000")
    ap.add_argument("--user", default="alex", help="who the rest is done as, once the users step made them")
    a = ap.parse_args()
    names = a.steps or [f.__name__ for f in STEPS if not getattr(f, "on_request", False)]
    # The VM's own tester account makes the family; everything after is done as
    # alex, so pages show "by alex"
    for user in ("tester", a.user):
        c = T.Client(a.url)
        T.login(c, argparse.Namespace(user=user, password=None, secret_file="/etc/thothnas.secret"))
        for fn in STEPS:
            if fn.__name__ in names and (fn is users) == (user == "tester"):
                print(f"== {fn.__name__}", flush=True)
                fn()


if __name__ == "__main__":
    main()
