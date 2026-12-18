# 4. Living with the rest of the system

A section rarely stands alone. The Filesystems page warns before unmounting a
disk a share uses, the firewall opens a service's ports, the write cache keeps
backups out of memory. Each of those works because sections register what
they use at import time. This chapter lists the registries and when a section
needs each one.

All of them take functions, not lists, so they are read when needed and always
match the database. `svc.paths_query(sql, split=None)` builds such a function
from a query returning `(what, path)` rows:

```python
svc.register_paths("MergerFS", "/mergerfs/",
                   svc.paths_query("SELECT 'pool ' || name, paths FROM mergerfs_pools", split=":"))
```

## Folders a section uses

`svc.register_paths(section, url, source, apply=None)`: `source()` returns
`[(what, path)]`, such as `[("share media", "/srv/media")]`. The Filesystems,
Btrfs and ZFS pages call `svc.path_users(folders)` before unmounting,
deleting or destroying, and list what would break, with links to those pages.
Register every folder a section's settings name (shares, job sources and
destinations, repositories), under the comment
`# Folders this section uses (svc.path_users)` at the end of the module.

### When a folder moves

The same registrations let Filesystems › fstab move a mount point with
everything that uses it. `svc.path_moves(old, new)` lists what a move would do,
and `svc.move_paths(old, new)` rewrites the database in one transaction. Then
`svc.apply_moved(...)` runs the restore step (`restore.py`) of each section that
had something moved, so it rewrites its files.

- Paths are compared folder by folder (`svc.moved_path`), never as text, so
  `/srv/disk10` is never taken for something inside `/srv/disk1`.
- `paths_query` can rewrite what it lists when every `SELECT` is
  `<what>, <column> FROM <table> [WHERE ...]` (with `split` or `json_key` as
  needed). Select the real column, not an expression.
- `paths_setting(read, keys, prefix)` needs the settings' prefix to rewrite
  them. A default inside the folder is stored with its new value.
- The restore step defaults to the one named like the url's first part
  (`/samba/` → `samba`). Pass `apply="<step>"` when the names differ, or
  `apply=fn(old, new, write)` for work of its own (managed symlinks do this).
- Text people write themselves, such as compose files and scripts, is never
  rewritten. A section lists it with `svc.register_mentions(section, url,
  find)`, where `find(folder)` returns `[(what, where)]`, and
  `svc.mentions_re(folder)` matches the folder as a whole path.

`tests/test_movepaths.py` checks that every registration can be rewritten (it
lists the exceptions) and that each one names a restore step that exists.

## Mounts a section keeps

`svc.register_mounts(section, url, source)`: `source()` returns
`[(what, mount point)]`. The Filesystems page uses them to tell mounts
ThothNAS made from ones set up some other way. A section that mounts things
(MergerFS pools, remote mounts, encrypted disks) registers them.

## Backups and the write cache

The write cache (`modules/writecache.py`) keeps busy system folders in memory
and writes them to disk now and then. A backup written into such a folder
could be lost at a power cut without anyone noticing, so backups never go there:

- When saving a local destination, check it:
  `err = svc.backup_dest_error(path)` returns a message for the user, or `""`.
- Register the section's destinations with
  `svc.register_backup_dests(section, url, source)`, so the Write cache page
  refuses to cache a folder that holds them.

## Disks shared over the network

iSCSI Targets and NVMe over TCP give another machine a disk to put its own
filesystem on. Formatting it here, mounting the client's filesystem, building
a RAID, pool or volume group on it, or sharing it a second time corrupts it.
So a section that shares block devices registers them:

```python
blockdev.register_exports(N_("iSCSI Targets"), "/tgt/", source)  # source() -> [(what, path)]
```

and a page that uses disks leaves out what `blockdev.exported()` lists
(`{kernel name: reason}`, covering the disks and partitions each shared device
is made of or made into) or refuses with `blockdev.exported_by(path)`.
`blockdev.free_devices()`, `blockdev.in_use()` and the Filesystems page's busy
check already do. A device saved in a configuration is saved as
`blockdev.stable_path(path)` (its by-id, /dev/zvol or /dev/mapper link), since
`/dev/sdb` can be another disk after a reboot.

## Network services: interfaces

The Network page chooses which interfaces each service listens on, stored as
the `<prefix>listen` setting (space-separated interface names, empty for all).
A network service registers itself:

```python
svc.register_listener("minidlna", "DLNA", "minidlna", PREFIX, _apply, units=[SERVICE])
```

- `apply(task)` rewrites the service's configuration and restarts it; the
  Network page calls it after a change.
- A service that takes **interface names** reads `svc.listen_names(PREFIX)`
  and follows address changes by itself (Samba, DLNA).
- A service that takes **addresses** passes `by_address=True` and reads
  `svc.listen_addresses(PREFIX)` (`None` means all). `modules/listen.py`
  watches for address changes (DHCP, a network change) and calls `apply`
  again when the addresses it used are gone. An interface without an address
  gives loopback only, so a missing address never opens a service everywhere.
- `single=True` for a service that can bind only one address.

## Network services: the firewall

The firewall (`modules/firewall.py`) builds one nftables table,
`inet thothnas`, from what this machine runs. Its `services()` lists each
service with its ports; the page lets the owner choose who can reach each
one (the local network, anyone, some addresses, nobody). A new network
service adds a line there, or the firewall blocks it:

```python
("example", "Example server", "example", [_port("example_", 1234)], [], "lan", ""),
#  id         name for the page   feature  TCP ports                  UDP  default  note
```

Ports are read from the section's settings each time (`_port`, `_column`), so
when the owner changes a port, the firewall watcher rebuilds the rules by
itself. A service whose feature isn't installed, or with no ports, isn't
listed. Rules made from the page are undone by `bin/tn-firewall-rollback`
unless the owner keeps them in time, as on the Network page, so a mistake
can't lock them out.

## Shared system files

When ThothNAS writes a file other programs or the owner also edit
(`/etc/fstab`, `/etc/exports`, `/etc/crypttab`), it changes only the lines it
marked as its own and keeps the rest. Files it owns outright start with a
"generated by ThothNAS" comment. Name logs `/var/log/thothnas-<name>.log` and
anything else on disk with `thothnas` or `tn-`.

A section that writes system files also registers a restore step
([Configuration backup](06-config-backup.md#what-sections-need-to-provide)).

## Snapshots

Btrfs, ZFS and bcachefs share `modules/snapshots.py`:

- names: `snap_name(prefix)` gives `<prefix>-YYYYmmdd-HHMMSS`, local time.
  Btrfs and bcachefs keep them in `<mount>/.snapshots/<subvolume>/`, ZFS in
  `.zfs/snapshot/`. One naming lets Samba show them all as Previous Versions
  (`samba_previous_versions(path)`) and lets pruning tell a job's own
  snapshots from others.
- pruning: `to_prune()` / `prune()` by count or age, with a free-space floor.
- jobs: a `Kind(name, table, values, run, title)` per job type, and
  `job_routes(bp, kinds, section)` adds the list, add, edit, delete and run
  routes; `cron_jobs(kinds)` and `run_scheduled(...)` connect them to cron.
- sending to other machines: one SSH key (`public_key()`, `ssh_cmd(job, ...)`).

Backup sections leave `.snapshots` out of what they copy.

## Telling the owner

- `notify.send(event, subject, body, level=...)` for something that happened
  (a job's result). `event` is one of `notify.EVENTS`; add one for a new kind,
  so the owner can turn it off or move it into a summary.
- `notify.alert(key, event, problem, ok_subject)` from a check registered with
  `notify.register_check()`, for a problem that lasts. It sends when the
  problem starts, reminds while it lasts and says when it's over.
- Scripts and daemons use `bin/tn-notify`, which takes `mail`'s options.
  Nothing calls `mail`.

Failures need no code: error replies, crashes, failed tasks and failed cron
jobs are recorded on the Errors page. Something that fails out of sight (a
watcher thread) calls `errors.record(source, title, message, detail)`.
