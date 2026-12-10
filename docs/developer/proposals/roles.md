# Proposal: roles and per-section permissions

Status: **built**: the tables, registry, checks, Roles tab, tests, and the
first sections, backups, storage and Notifications opened (see
[What's open](#whats-open)), with three built-in roles and an end-to-end test
(`t_d_roles` in `tests/test_thothnas.py`, disposable tier). The decisions made in review are in [Decisions](#decisions).

## The problem

Today there are two kinds of people who sign in:

- **Administrators** (the `thothnas` group) reach all 81 blueprints. ThothNAS
  runs as root, so an administrator is root in practice.
- **Regular users** reach only what is marked `for_users`: the file browser
  (as themselves), their share links, tasks, two-factor login, API tokens and
  their part of Settings.

Nothing sits in between. A household or small office often wants to hand out
part of the NAS: someone who looks after Dynamic DNS and notifications, a
helper who checks disk health, backups and logs but changes nothing. Today each
of them would have to be root.

## Decisions

From the review of the first draft:

1. Roles are given to **Linux groups only**, never to single users. Who has a
   role is managed by group membership on Users & Groups.
2. There are three levels: **view**, **operate** and **manage**. Operate is
   for running what an administrator set up (a backup's *Run now*), never for
   changing it. It was left out of the first answers and brought back for
   backups.
3. **Root-equivalent access stays with administrators.** A level that amounts to
   root on a section can't be granted at all, not even with a warning.
4. Roles are managed on a **Roles tab on Users & Groups**.
5. **No per-object rights** (one backup job, one share). Roles grant whole
   sections.

What follows from 2 and 3: manage on a backup section is root-equivalent (a
job's script or destination can reach anything), so it stays with
administrators. **Operate** on a backup section is not root-equivalent: it runs
a job exactly as an administrator set it up, which is what the schedule does
anyway. So a *Backup operator* can start, dry-run and cancel backups, but can't
add, change or delete jobs, repositories or settings.

## Which sections are root-equivalent

Many sections give root to anyone who can change them, whatever the UI says:

| Kind | Sections | Why it's root |
|---|---|---|
| Runs what you type | Terminal, Scripts, Compose, KVM, MicroVMs, Services & Logs, DB editor | Commands, containers with host mounts, VM definitions, unit files |
| Hooks in jobs | Borg, restic, SnapRAID, Compose jobs | A job's pre/post script runs as root |
| Writes files anywhere as root | rsync, rsnapshot, Cloud sync, USB backup, System backup, Timeshift, File browser (admin side), Clean up, Duplicates, Write cache | A restore or sync into `/etc` (a cron file, a sudoers file) |
| Shares paths | Samba, NFS, SFTP, TFTP, iSCSI, NVMe over TCP | Share `/` or `/etc` writable |
| Owns the system | Users & Groups, SSH, Updates, Repositories, Kernel, Features, Settings › Server, Systems, S3 storage, Configuration backup | Make an account an admin, add a key, install a package, restore a configuration |
| Owns the network edge | Network, Firewall, Reverse proxy, WireGuard | Lock everyone out, or open the NAS to the internet |
| Storage itself | Filesystems, RAID, LVM, ZFS, Btrfs, bcachefs, mergerfs, Encryption, SnapRAID | Mount over system folders, wipe disks |

Some are root-equivalent even to **view**: the DB editor (every secret in
the database), Terminal, and Config changes, which shows `/etc` files.

Sections a role can **manage** are the ones where nothing they change reaches
root. Each is checked before it's opened. The list is short on purpose and
grows only as sections are checked.

## What's open

Phase 2 checked these and opened them in `SECTIONS`:

| Section | Up to | What the check found |
|---|---|---|
| Hardware | view | Only reads |
| Temperatures | view | Its sensors are shell commands run as root, so changing them stays with administrators. The first draft had it as manageable, which was wrong |
| Errors | view | Entries hold others' command output, so someone who isn't an administrator sees only errors from their own requests and tasks |
| Disk power | manage | Values come from lists, disks from the machine's own list |
| Disk speed | manage | A role tests only folders in `/srv`, `/mnt`, `/media` and `/export`; a disk test only reads |
| Dynamic DNS | manage | *Other (update address)* and *Other (dyndns2)* make the NAS call a typed address, which a role could aim at the NAS's own network; only administrators set those up, change or delete them. *Update now* is `@operate` |
| Power schedule | manage | Turns the NAS off and on, nothing more |
| Speed test (iperf3) | manage | Tests to a checked host name; the server on a fixed port. *Run now* is `@operate` |

Phase 3 opened the backups:

| Section | Up to | What the check found |
|---|---|---|
| BorgBackup, restic, rsync, rsnapshot, Cloud sync, USB backup, System backup | operate | Passphrases and passwords were already left out of their replies. `roles.hide` blanks pre/post scripts, extra options, rclone settings and environments for people who aren't administrators, since those often hold credentials. Borg's key export, environment variables and client key download are `@admin_required`. Each *Run now* is `@operate`; everything else stays manage, including restores, archive browsing (a `POST`), forgetting snapshots and *Keep only the newest…* |
| Timeshift | view | The Timeshift tab on System backup. *Snapshot now* takes a comment, so it isn't an operate route |

The built-in **Backup operator** role gives operate on those seven and view on
Timeshift and Errors. It's made once at startup with no groups; an
administrator adds groups to it on the Roles tab.

Phase 4 opened storage:

| Section | Up to | What the check found |
|---|---|---|
| Filesystems, RAID, LVM, MergerFS | view | Their `GET`s only read (Filesystems' erase check and device finder too). Scrubbing a RAID array names it by device, not id, so it stays manage |
| ZFS, Btrfs, bcachefs | operate | Operate runs their scheduled jobs (snapshot, scrub, replicate), `snapshots.job_routes`' and bcachefs's own *run*. ZFS's `keylocation` (which can be an `https://` address with a token) is hidden, and lines about keys are left out of its *details* and pool reports (`zpool history` replays `zfs set keylocation=...`). The replication key routes are `@admin_required`: reading one makes the key the first time, a `GET` that writes |
| SnapRAID | operate | Its command route also runs *fix* and *undelete*, so it stays manage; a new `/api/arrays/<id>/run` (`@operate`) runs only the sync script as set up, which the page's *Run sync script* now uses. Before/after hook commands are hidden |

Encryption (LUKS) stays closed: its header download and key handling are what
it's for.

The storage pages' read-only reports (ZFS's status, disks, properties,
history, disk activity and snapshot diffs; Btrfs's usage and diffs;
bcachefs's usage, options and details) stay visible to people who can only
view; in ZFS's *More…* menu only the changing entries are hidden.

**Notifications** opened to view afterwards: someone with a role sees the
problems going on and the subjects of what was sent. Channels are left out (an
ntfy topic or a webhook address is a secret of its own), delivery errors are
hidden, and a message's text and the mail queue are `@admin_required`. Its
settings write root's smartd and mail configuration, so never manage.

Built-in roles, each made once at startup with no groups:

| Role | Gives |
|---|---|
| Backup operator | operate on the seven backup sections; view on Timeshift and Errors |
| Storage watcher | view on Hardware, Temperatures, Disk power, the storage pages, Notifications and Errors |
| Viewer | view on every section that can be given |

Found while checking Disk speed, and fixed for everyone: a folder test wrote a
file with a fixed name in the folder as root, so anyone who could write the
folder (a Samba user) could plant a symlink by that name and have fio overwrite
the file it pointed to. Tests now run in a new root-only folder reached through
a descriptor (`/proc/self/fd/N`).

Changes a role makes are recorded in Config changes under that person's name,
like an administrator's.

## The model

### Three levels per section

| Level | Allows | Which routes |
|---|---|---|
| **view** | Open the page and read its state | `GET`/`HEAD` |
| **operate** | Run what's set up: a job's *Run now*, a scrub, a check | routes marked `@operate` |
| **manage** | Change anything on it | every other route |

Each level includes the ones above it. Most routes need no marking: `GET` is
view and anything unmarked is manage, the safe default. A `GET` route that
changes something would break this, so `tests/test_roles.py` checks for those
in the sections roles can reach (see Tests).

#### What an operate route may do

`@operate` (auth.py) goes only on routes that follow all of these rules. This
is what keeps operate from being root:

1. It acts on something an administrator made, named by its id in the URL (a
   job, an array, a pool), or takes no input at all (a section with one job,
   such as System backup). It never takes a path, a host, a command or a
   destination.
2. Its only other inputs are flags that do less: *dry run*, *verbose*,
   *progress*, or a choice among the job's own configured options (rsnapshot's
   levels). Anything that could do more, delete more or reach elsewhere is
   ignored when the caller can't manage.
3. It deletes nothing beyond what the job's own settings delete when it runs on
   schedule. A restore is never operate: it writes where the caller says.

Each operate route is checked against these rules before it's marked. (An
earlier draft said System backup's run took a `keep` count; it doesn't. `keep`
belongs to its *Keep only the newest…* route, which stays manage.)

The operate routes so far, all `POST`: BorgBackup's archive *run* (dry run,
progress), restic's job *run* (dry run), rsync's (dry run, verbose), Cloud
sync's (dry run), rsnapshot's (one of the job's own levels), USB backup's
(none), System backup's *Back up now* (none, no id), Dynamic DNS's *Update now*
and iperf3's *Run now*. The Btrfs/ZFS job routes' *run* come with the storage
sections. Cancelling a task someone started themselves is already allowed
(Tasks).

### Roles

A **role** is a named set of `(section → level)` grants, given to groups:

```sql
CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    builtin INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS role_grants (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    section TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('view', 'operate', 'manage')),
    PRIMARY KEY (role_id, section)
);
CREATE TABLE IF NOT EXISTS role_groups (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    groupname TEXT NOT NULL,
    PRIMARY KEY (role_id, groupname)
);
```

A person's level for a section is the highest any of their groups' roles
gives. Group membership is read on every request, as `is_admin` does now, so
taking someone out of a group takes effect at once. Administrators are
unchanged (the `thothnas` group, everything), so nothing changes for existing
installs. The `thothnas` group itself can't be given a role, since it already
has everything.

Who may sign in doesn't change. Someone with a role is a regular user, so
`[server] user_logins` must be on and their account must pass `account_error`.

Built-in roles, added once their sections are open (phase 2 and 3), which can
be edited but not deleted:

- **Viewer**: view on every view-safe section.
- **Storage watcher**: view on Hardware, Temperatures, Disk power, Disk speed,
  RAID, ZFS, Btrfs and Filesystems (where view-safe).
- **Backup operator**: operate on Borg, restic, rsync, rsnapshot, Cloud sync,
  USB backup and System backup (where view-safe); view on Notifications and
  Errors. It can see and start backups, not change them.

### The section registry

`SECTIONS` in `modules/roles.py` lists every blueprint with its label, its
sidebar group and what a role may get on it:

```python
"ddns": ("Dynamic DNS", "Network", "manage"),
"borgbackup": ("BorgBackup", "Backup", "operate"),
"terminal": ("Terminal", "System", None),
```

It's one table rather than a call in each module, so everything opened to
roles is reviewed in one place. `test_roles.py` fails when a blueprint is
missing from it.

`grantable` is the highest level a role may give: `"manage"`, `"operate"`,
`"view"`, or `None` (administrators only). `"operate"` only means something on
a section that has `@operate` routes. It's set from two checks:

- **Root-equivalent**: a level that amounts to root is never grantable. This
  is decision 3.
- **View-safe**: view is grantable only once the section's `GET` replies are
  checked to hold no secrets. Many `/api/state` replies carry passwords or keys
  today (Cloud sync credentials, WireGuard private keys, S3 secrets, SMTP
  passwords). A section either leaves them out for people who aren't
  administrators or stays `None`.

New sections start as `None`, so a section is opened to roles only on purpose.
Granting above `grantable` is refused when a role is saved. `check_access`
checks it again on every request, so a section that is later lowered closes at
once, even for roles saved before.

### Enforcement

`check_access` (auth.py) grows from "admin, or `for_users`" to:

1. An administrator, or a view marked `for_users`: allowed, as today.
2. Otherwise, the level the request needs: `view` for `GET`/`HEAD`, `operate`
   for a view marked `@operate`, `manage` for the rest.
3. Allowed when the person's level for `request.blueprint`, capped at its
   `grantable`, is at least that.

`@admin_required` still takes a single route back to administrators, inside a
section a role can manage.

The rest:

- **Sidebar and pages**: `base.html` shows only the sections the person can
  view. Templates get `can_manage`, and pages hide their change controls without
  it. The server check is what counts; hiding just keeps the page tidy.
- **Tasks**: someone who isn't an administrator sees only their own tasks, as
  regular users already do.
- **API tokens**: a token can do what its owner's roles allow, and a read-only
  token stays view. A full token can operate, which lets a script start
  backups.
- **Systems**: a signed request names the user, and the other server applies
  its own roles to that name.
- **Config changes**: changes by people with roles are put down to them, as now.

### The Roles tab (Users & Groups)

- A list of roles with their groups and a summary of what they grant.
- A role editor: the name, the groups (with the group picker), and a table of
  sections by sidebar group, each with *none / view / operate / manage* (operate
  only where the section has it). Levels above a
  section's `grantable` aren't offered, with a short note why ("only
  administrators: this section can change the whole system").
- On each user, the roles their groups give, so it's clear what someone can do.

## Tests (`tests/test_roles.py`)

- Every blueprint is in the registry, and `grantable` is one of the three values
  (like `test_restore_steps.py`).
- `check_access`: view lets `GET` through and refuses `POST`/`PUT`/`DELETE`;
  operate also allows the `@operate` routes and nothing else; manage allows
  everything; a grant above `grantable` gives only `grantable`; the
  `thothnas` group can't be given a role; leaving a group removes the access at
  once; with `user_logins` off nobody but administrators gets in.
- Every `@operate` route is a `POST` with an integer id in its URL, or reads
  nothing from the request, so no route can be marked operate that acts on
  something named by the caller.
- An operator on a real section (rsnapshot, Borg) sees jobs with their scripts
  hidden, runs a job, and can't change or delete it or reach Borg's keys.
- `tests/test_roles_sweep.py`: for every section with `grantable` view or above,
  every `GET` route, called as a viewer, replies with no secret in it (markers put
  first in every column and setting that can hold one) and writes nothing (the
  database unchanged, no file written); only `@admin_required` routes refuse. A
  control test turns `roles.hide` off and checks the sweep then finds the
  secrets. It found, when first run, Borg's repository environment values and
  Temperatures' sensor commands in replies to viewers; both are hidden now.
- Roles are refused for nonexistent groups and unknown sections.

## Rollout

1. **Groundwork** (done): the tables, the registry with every blueprint at `None`,
   level checks in `check_access`, the Roles tab, and `test_roles.py`. Nothing
   is grantable yet, so nothing changes for anyone.
2. **The first sections** (done): check Hardware, Temperatures, Disk power, Disk speed,
   Dynamic DNS, Power schedule, Notifications, iperf3 and Errors, and open
   them. The sidebar and page controls follow the person's level.
3. **Backups** (done): make their `GET` replies safe, check and mark their
   operate routes, open them up to operate, and add the built-in Backup
   operator role.
4. **Storage** (done): the views, and their scheduled jobs and SnapRAID's sync
   script as operate.
5. **More** as sections are checked, one by one.
