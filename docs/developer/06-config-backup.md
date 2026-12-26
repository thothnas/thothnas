# 6. Configuration backup

The design of configuration backup and restore, built in
`modules/configbackup.py` and `restore.py`, with the decisions at the end.
Settings › Configuration backup is the page.

## Goal

One file that takes a freshly installed ThothNAS back to the setup the
system had when the file was made. Install Debian or Ubuntu, install the
ThothNAS package, upload the file, and the shares, users, schedules, VMs'
definitions, mounts and services come back as they were.

It is **not** a backup of data. Share contents, VM disks, container
volumes, backup repositories and the data on RAID, ZFS, LVM or LUKS disks
are not in the file. A restore expects those disks to still be there (the
usual case: the system disk died or was reinstalled) and reports anything
it can't find.

It is also not the System Backup section (`modules/sysbackup.py`), which
images the whole system disk. A configuration backup is a few hundred KB,
so it can be made often and kept anywhere.

## What goes in the file

Most of ThothNAS's state is already in its database, and each section
writes its system files from there (the "config files are written from
Python" rule). So the file is mostly the database, plus the things that
only exist outside it:

| What | Where it lives | Restored by |
|---|---|---|
| Every section's settings: shares, exports, jobs, mounts, tunnels, stacks, scripts, schedules, microVMs | `/etc/thothnas.db` (copied with SQLite's backup API, so it's consistent while the server runs) | replacing the database, then each section's apply step |
| Compose stack files: the compose file, `.env` and overrides at the top of each stack folder (not its data), and the links between them such as `compose.yml` → `<name>.yml` | the stack folders | copied back and the links made again, only where the folder doesn't have them already |
| Server settings: port, HTTPS, certificate paths | `/etc/thothnas.conf` | copied back |
| HTTPS certificate and key, when they're under `/etc/thothnas` or named in the config | those files | copied back |
| The login token secret | `/etc/thothnas.secret` | copied back, so existing HMAC links keep working |
| Installed features | `thothnas-feature-*` metapackages | installing each feature again (see the restore steps) |
| Local users and groups (UID ≥ 1000), their group memberships and password hashes | `/etc/passwd`, `/etc/group`, `/etc/shadow` | creating each missing user and group with the same IDs and setting the hash |
| Samba passwords | Samba's password database (`passdb.tdb`) | importing the entries with `pdbedit` |
| LUKS key files | `/etc/luks-keys/` | copied back (see open question 2) |
| bcachefs keys | `/etc/bcachefs/keys` | copied back |
| ZFS keys for datasets unlocked at boot, where remote keys are fetched from, and passphrases sealed for Tang or the TPM2 (a TPM2 seal opens only on the same machine) | `/etc/zfs/keys/`, `/etc/zfs/remote-keys/` | copied back; the ZFS restore step sets them up again |
| The SSH key and known hosts ZFS replication and Btrfs send jobs use | `/etc/thothnas/replication-keys/` | copied back, so other machines keep accepting the key |
| SFTP users' SSH keys | `/etc/thothnas/sftp-keys/` | copied back |
| The SSH key and known hosts rsync jobs use | `/etc/thothnas/rsync-keys/` | copied back, so other machines keep accepting the key |
| Uploaded themes and fonts, the login page's background image and each user's page background | `/etc/thothnas/themes/`, `/etc/thothnas/fonts/`, `/etc/thothnas/login/`, `/etc/thothnas/backgrounds/` | copied back |
| KVM: VM, network and storage pool definitions | libvirt (`virsh dumpxml`, `net-dumpxml`, `pool-dumpxml`) | defined again, once their disks and pools are present |
| Lists of VM and microVM backups on other disks | `/etc/thothnas/backup-vm.list`, `/etc/thothnas/microvm-backup.list` | not stored: the VM list is rebuilt by its sync step from the backup jobs' folders; the microVM sync only drops entries, so microVM backups made before the restore have to be added back by hand |
| Hostname and timezone | the system | set again, if the user ticks that box on restore |

Left out on purpose: per-user dashboard and sidebar preferences are in the
database anyway; the error log and the dashboard's history samples are
emptied on restore (they describe the old system's past, not its setup);
apt sources a feature added come back when the feature is installed again, and
repositories and pinning rules added on System › Repositories are in the
database, so its restore step writes them again; edits to other sources and
preferences files are not kept. Held packages are listed in the settings, and
held again when they're installed.

## The file

`thothnas-config-<hostname>-<date-time>.tnbackup`, made like this:

1. A tar archive with `manifest.json` at the top and the files above under
   `files/`, at their real paths (`files/etc/luks-keys/...`).
2. Compressed with gzip.
3. Encrypted with a passphrase the user chooses: scrypt turns the passphrase
   into a key, AES-256-GCM encrypts. Both come from `python3-cryptography`,
   which ansible-core already needs; it would become a direct dependency of the
   package. A short plain header (a magic string, the format version, the
   scrypt salt and parameters) comes first so the file says what it is.

Encryption isn't optional: the database alone holds WireGuard private keys,
backup repository passwords, remote mount credentials and Wi-Fi passwords, and the file
also has password hashes and possibly LUKS keys.

`manifest.json` holds the ThothNAS version and database schema version, the
date, hostname, OS release, the list of installed features, the users and
groups, and for each storage item its identity on disk: RAID array UUIDs,
ZFS pool names and GUIDs, LVM volume groups, LUKS UUIDs and the filesystem
UUIDs that `fs_mounts` refers to. The restore preview reads only this.

## Making a backup

- **By hand:** Settings › Backup & restore › "Download configuration
  backup". It asks for the passphrase twice and downloads the file.
- **On a schedule:** the same page can save one to a folder on a cron
  schedule, keeping the newest N (like the other backup jobs, through
  `sync_cron()` and `jobrunner.py`). The passphrase is stored in the
  database for this, so these files are only as safe as the system's own
  disk. The folder should be on a data disk, not the system disk.

## Restoring

Restoring is offered on the same page, and on the first page a fresh
install shows after login, when the database has no settings yet.

### 1. Preview (changes nothing)

Upload the file and enter the passphrase. The page shows:

- when and where it was made, and which ThothNAS and OS version made it;
- the features that will be installed;
- the users and groups that will be created, and any that clash with an
  existing user or group of the same name but a different ID;
- each disk the setup needs (RAID arrays, ZFS pools, volume groups, LUKS
  devices, filesystems in mount entries), each marked found or missing;
- whether it will replace an existing setup on this system (any settings in
  the database), which needs an extra confirmation.

It refuses a file from a newer ThothNAS than the one installed (its
database may have columns this version doesn't know) and says to update
ThothNAS first. An older file is fine: `init_db()` adds what's missing.

### 2. Restore (a task, with its output shown as usual)

The order matters: storage before mounts, mounts before shares, features
before the sections that need their packages.

1. Copy the current database to `/etc/thothnas.db.before-restore`, so a
   mistaken restore can be undone by hand.
2. Put the database in place and run `init_db()` on it (upgrades an older
   schema). Copy back the server config, secret and certificate.
3. Create the missing groups, then users, with their IDs, groups, shells and
   password hashes. Existing users are left alone, except for adding the
   group memberships the file lists.
4. Install each feature in the file that isn't installed, through the
   normal install playbook (so this takes as long as installing them by
   hand: ZFS several minutes). A feature that can't be installed here (say,
   bcachefs on Ubuntu) is reported and its sections skipped.
5. Copy back the key files, SFTP keys, themes, fonts and the background pictures.
6. Bring up storage: assemble RAID arrays, activate LVM volume groups,
   import the ZFS pools by GUID, unlock LUKS devices that have their key
   file. Then apply the mount entries (`apply_fstab()`), which mounts
   everything under `/srv`.
7. Apply every section, in a fixed order (below). Each writes its system
   files from the restored database and starts or stops its services.
8. Import the Samba passwords, define the KVM networks, pools and VMs whose
   disks exist, rebuild the backup lists, run `sync_cron()`.
9. Restart ThothNAS (the login secret and port may have changed) and show a
   report: what was restored, and everything that was skipped and why.

A step that fails is reported and the restore carries on with the next; it
never stops halfway with nothing said. Running the restore again is safe:
every step checks what's already there.

## What sections need to provide

Each section's own `apply`/`write_*` function is called from its own routes.
The restore needs to call all of them, in order, without knowing each one,
so each section registers a small `restore_apply` at the end of its module:

```python
from restore import WriteTask, register_apply

def restore_apply(write) -> int:
    return apply(WriteTask(write))

register_apply("samba", restore_apply, "sharing", feature="samba")
```

It takes a `write` callable (task output), rewrites the section's system
files from the database, sets its services on or off, and returns an exit
code. The stage (`storage`, `mounts`, `sharing`, `services`, `backup`) sets
the order; a step whose feature isn't installed is skipped.

`tests/test_restore_steps.py` (no root needed) fails when a module writes
under `/etc` without registering a step and isn't listed in its
`NOT_REGISTERED` with the reason.

Sections and their apply step today, as found in the code:

| Order | Section | Existing function |
|---|---|---|
| storage | mdadm | `mdadm._sync_conf` |
| | luks | `_write_crypttab` (needs a wrapper) |
| | filesystems | `apply_fstab` |
| | mergerfs, snapraid, remotemount | `apply_units` (mount units), `write_configs`, `apply_mounts` |
| sharing | samba, nfs, sftp, minidlna, tftp, aptmirror, tgt, nvmet, rsync, share links | `apply` / `_apply` |
| services | wireguard (`apply_tunnel` per tunnel), firewall, fail2ban, clamav, nut, iperf3, avahi, anacron, aptrepos (the repositories and pinning rules added on its page), updates (held packages) | `apply` and friends |
| | compose | `apply_docker_settings`, `write_stack_file`; stacks are brought up only if they were running (open question 3) |
| | microvm | `sync_conf`, autostart units |
| backup | restic, rsnapshot, borgbackup, sysbackup, timeshift | `write_configs`, `write_conf`, `write_config`; borgbackup's `serve_apply` rewrites its clients' keys in each user's `authorized_keys` |
| last | cron | `sync_cron` |

## Testing

- `tests/test_restore_steps.py`: every section is covered (above).
- `tests/test_thothnas.py`, section `configbackup`: the read and crud tiers
  check the schedule settings, input checks, a download, a wrong passphrase
  and the preview. The disposable tier removes a user, an NFS export and a
  script, restores over the running setup and checks they're back (password
  hash included), and runs a scheduled backup.
- `tests/vm/run.sh --reinstall-test`: on one VM, mdadm, Samba and NFS are
  installed, a RAID 1 on two spare disks gets an ext4 filesystem mounted
  through Filesystems › fstab, a user gets a Samba share on it, it's
  exported over NFS, and a script is added; then a backup is downloaded.
  The VM is powered off and started again from a fresh system disk with the
  same spare disks. There the backup is restored as on a new install, and
  the test checks that the three features were installed again, the array
  assembled and mounted (a marker file is read back), the user has the same
  password hash and can log in to the Samba share, the export and the script
  are back.

## Decisions (2026-10-26)

1. **Where:** a "Configuration backup" card on Settings; the dashboard of a
   fresh install points to it.
2. **LUKS key files:** included by default, with a checkbox to leave them
   out (a restore then reports those devices as needing their passphrase).
3. **Stacks and VMs after a restore:** what was set to start at boot (VM and
   microVM autostart, compose stacks marked enabled) is started; the rest
   stays stopped.
4. **Restoring over an existing setup:** allowed, with an extra confirmation
   and the old database kept as `/etc/thothnas.db.before-restore`.
5. **Scheduled backups' passphrase:** stored in the database; the page says
   those files are only as safe as the system disk.
6. **Host name and time zone:** restored when a box on the restore page is
   ticked, which it is by default.

## Not covered yet

- LXC containers (`lxc:///`) aren't in the backup; KVM VMs are.
- NetworkManager's profiles, also those changed on the Network page: they stay
  in NetworkManager and ThothNAS keeps no copy (`modules/networkmanager.py`).
- Settings the user changed outside ThothNAS (network configuration, apt
  sources not added by a feature, packages installed by hand) aren't part
  of a ThothNAS configuration and aren't restored.
