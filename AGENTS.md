# AGENTS.md

ThothNAS is a web UI for managing a Debian NAS, written in Flask with SQLite and Ansible.
It runs as root from `/opt/thothnas` (`thothnas.service`). It is packaged as a `.deb`
and licensed GPL-3.0-only, copyright Aaron Murray.

## Layout

- `app.py`: creates the app, registers every blueprint, and serves the dashboard and
  the system stats API. On startup it runs `init_db()`, `sync_cron()` and the legacy
  feature migration.
- `config.py`: reads `/etc/thothnas.conf` (the `[server]` section) and
  `/etc/thothnas.secret`.
- `auth.py`: PAM login and HMAC token auto-login. Members of the `thothnas` group are
  administrators; other login accounts (uid in `login.defs`' range, a real shell) are
  regular users, who may sign in only when `[server] user_logins` is on (off by default). Protect every route with `@login_required`. `check_access` refuses
  regular users everything not marked `for_users` (a blueprint or a view;
  `@admin_required` takes one back), plus what their groups' **roles** give
  (`modules/roles.py`: view = GET, `@operate` routes, manage = the rest, capped by
  the section's `grantable` in its `SECTIONS` table, where a new blueprint goes at
  `None`; see `docs/developer/proposals/roles.md`). They get the file browser, their own share links
  and tasks, and their own part of Settings. Their file work runs as them
  (`modules/asuser.py`: `as_user`, `user_cmd`), never as root.
- `db.py`: the SQLite schema in `init_db()` (`/etc/thothnas.db`), the `get_db()`
  context manager, the settings helpers, and the database editor UI.
- `features.py`: optional features, i.e. packages installed on demand (see below).
- `i18n.py` + `translations/`: translations, with Python's gettext and Jinja's i18n
  extension. Text is marked with `_()` (Python, templates, and JS through `main.js`),
  `ngettext`/`_n` for counts, and `N_()` for constants translated where they're shown.
  The language is the user's pref, then the login page's cookie, then the browser's,
  then English. `translations/tool.py` extracts, merges and compiles the `.po` files
  (GNU gettext). Every page is converted; what stays English and how to mark a
  new section are in `docs/developer/11-translations.md`.
- `tasks.py`: background tasks. Long-running work goes through
  `start_task` / `task_response`, and the frontend follows it with
  `followTask` / `runTask`.
- `modules/errors.py`: the Errors page. Error replies, crashes, failed tasks and
  failed cron jobs are recorded in `error_log` by hooks in `app.py`, `tasks.py`
  and `jobrunner.py`, so modules don't need to do anything.
- `modules/services.py`: Services & Logs (systemctl and the journal).
- `modules/confighistory.py`: System › Config changes, a git history of `/etc`
  (`/var/lib/thothnas/config-history`, built file by file, not with `git add`).
  Hooks in `app.py`, `tasks.py` and `jobrunner.py` snapshot before and after each
  admin request, task and job, so changes are put down to what made them and
  others show as made outside ThothNAS. Work in a background thread of its own
  wraps itself in `confighistory.recording(...)`. Secrets (files only root can
  read, key-like names) are kept as a checksum only, never copied, except root-only
  settings listed in `READABLE`. Password values (`MASKS`) are replaced before a
  file is stored; NetworkManager's profiles show only what's known to be harmless, and a netplan
  file whose passwords can't all be found is kept as a checksum. A new root-only settings file, or a new kind of password line,
  needs those lists updated.
- `modules/notify.py`: sends notifications. `notify.send(event, subject, body,
  level=...)` queues one, and a thread in the server sends it to the channels
  (email over SMTP, ntfy, Telegram, webhooks...), right away or in a daily or
  weekly summary as set for that event. It retries for a day.
  `notify.alert()` is for problems that last. Never call `mail`: scripts and
  daemons use `bin/tn-notify`, which takes `mail`'s options.
  `modules/notifications.py` is the System › Notifications page, the checks
  (space, RAID, ZFS, btrfs, services, sensors, updates, errors, boot) and two
  features: smartd (`smart`) and msmtp for root's mail (`system-mail`).
- `modules/configbackup.py` + `restore.py`: configuration backup and restore
  (Settings page). Sections register a restore step in `restore.py`; the design
  and what a backup holds are in `docs/developer/06-config-backup.md`.
- `modules/listen.py`: where services listen. Network services register with
  `svc.register_listener` and the Network page picks their interfaces (the
  `<prefix>listen` setting). A watcher rewrites services that bind addresses when
  those change, and serves the web UI per address when `[server] interfaces` is set.
- `modules/network.py`: Network › Network. Interfaces have two backends (`backend()`): ThothNAS's
  own netplan file with networkd once it took the network over, or NetworkManager where that
  runs the network (`modules/networkmanager.py`: its profiles are read each time, an edit is
  staged in `network_ifaces` and sets only what changed; nothing is taken over). There is no
  setting for it. ifupdown is only read, and can be taken over. `modules/netlosses.py` lists
  what a take-over would lose. Both are undone by `bin/tn-network-rollback` unless kept.
  Undo timers (also the firewall's and the server settings') are lost at a restart:
  `bin/tn-undo-pending`, run before each start of `thothnas.service`, sets them again. A new
  kind of change with an undo goes in its table.
- `modules/firewall.py`: the firewall (nftables, table `inet thothnas`). `services()`
  lists every network service with its ports, and the page sets who may reach each.
  A watcher reloads the rules when ports or networks change; a change from the page
  is undone by `bin/tn-firewall-rollback` unless kept in time.
- `modules/proxy.py`: Network › Reverse proxy, an nginx of its own
  (`thothnas-proxy.service`) serving hosts by name over HTTPS and passing them to an
  app or to ThothNAS. A host can ask for a ThothNAS login first: nginx's
  `auth_request` asks `/proxy/gate/check`, which reads a cookie of that host's own.
  Requests nginx passes to ThothNAS carry a key (never sent to the apps), and only
  with it does `ProxiedRequests` take the client's address from nginx's headers.
- `modules/systems.py`: System › Systems, running other ThothNAS servers from
  this one. Requests under `/systems/<id>/` are passed on to that server signed
  with a key it gave when it was added; `SignedRequests` (WSGI middleware) checks
  them there and sets `SCRIPT_NAME`, so its pages come back through this one.
  Pages build addresses with `tnUrl()` when not through `fetch` or links (see
  `docs/developer/05-systems.md`).
- `modules/vmmigrate.py`: moving a VM, shut down, to another ThothNAS from the Systems
  page (KVM › Manage › Backup / Move). Both halves are here: the sender's task and the
  receiver's `/kvm/api/migrate/` routes. Files go over in signed pieces and a broken copy
  can be gone on with; the original is never changed except for its autostart.
- `modules/btrfs.py`, `modules/zfs.py`: Storage › Btrfs and › ZFS. Both read
  their state from the tools every time and store only their jobs.
  `modules/snapshots.py` holds what they and bcachefs share: snapshot names
  (`<prefix>-YYYYmmdd-HHMMSS`, in `<mount>/.snapshots/<subvolume>/` on btrfs and
  bcachefs), pruning, the job routes (`job_routes`), the SSH key for sending
  snapshots, and Samba's Previous Versions. Backup sections leave `.snapshots`
  out. `bin/tn-zfs-remote-unlock` fetches ZFS keys from HTTPS at boot.
- `modules/aptrepos.py`: System › Repositories, apt's sources files (`.list` and
  deb822 `.sources`), edited in place. apt checks every change and a bad one is put
  back; earlier versions are kept in `/var/lib/thothnas/apt-history`. Repositories
  added there are `thothnas-repo-<name>.sources`, copied to the database for a restore.
  Its Pinning tab edits `/etc/apt/preferences.d` the same way (own rules in
  `thothnas-pin-<name>`, also copied to the database). Package holds (`apt-mark hold`)
  are on Updates › Held (`modules/updates.py`).
  `modules/aptmirror.py`: Sharing › APT Mirror, debmirror copies served by an nginx
  of its own (`thothnas-aptmirror.service`, never the system's `nginx.service`).
- `modules/dietpi.py`: DietPi's own updates, a card on the Updates page (routes in
  `modules/updates.py`). `bin/tn-dietpi-update` runs `dietpi-update 1` as a unit of its own,
  since its package updates can restart ThothNAS, and starts DietPi's services again if it fails.
- `modules/nvidia.py`: System › NVIDIA, two features. `nvidia` is the headless
  driver from NVIDIA's Debian repository (open modules built by DKMS, headers that
  follow the kernel metapackage, an optional series pin). `nvidia-container` is the
  container toolkit with Docker's nvidia runtime. A check alerts when the kernel
  that starts next has no module.
- `modules/containerd.py`: containerd's data folder (Compose › Settings), set with
  `--root` in a drop-in that also waits for its disk (`RequiresMountsFor`). A change
  stops Docker, copies the data and goes back if that fails; `.thothnas-stale` marks
  a folder whose data is an unfinished copy or was left behind. `modules/compose.py`
  writes `docker.service` a drop-in that waits for data-root's disk.
- `modules/metrics.py`: a thread in the server samples CPU, memory, load, network
  and disk once a minute into `metrics_samples` for the dashboard graphs
  (`static/js/charts.js`).
- `modules/disks.py`: Storage › Disks. Its Overview tab lists every disk with its
  health and opens the SMART report. Its Power and Speed tabs are `modules/spindown.py`
  and `modules/diskbench.py`, still features and role sections of their own (each tab
  has its own `data-level`); their old addresses lead to the tabs.
- `modules/spindown.py`: Storage › Disks › Power. `bin/tn-spindown` (`thothnas-spindown.service`)
  gives disks their APM/AAM/write cache/standby settings with smartctl, again after a
  replug or resume, and sends standby itself to idle disks that ignore their timer,
  never waking one (it reads `/sys/block/*/stat`). SIGHUP gives only changed disks theirs.
  `modules/diskbench.py`: Storage › Disks › Speed (fio; a disk is only ever read).
- `modules/ddns.py`: Network › Dynamic DNS, a thread in the server (no packages)
  that updates names when the public address changes, backs off on failures and
  stops for good on a refusal until the entry is saved.
- `modules/avahi.py`: Network › Network discovery (Avahi). Changes only its own settings in
  `avahi-daemon.conf`, in place; its announcements are `/etc/avahi/services/thothnas-*.service`,
  and a thread keeps the built-in ones on their service's port. Samba announces itself.
- `modules/catchup.py`: "Run later if missed" (a job's `catchup` column). `jobrunner.py`
  notes each start in `job_catchup`; a thread starts what was due while the NAS was off
  or asleep in `thothnas-catchup.service` (`jobrunner.py catchup 1`), one job after another.
- `modules/powersched.py`: System › Power schedule. Cron runs `jobrunner.py power <id>`,
  which waits while busy (ThothNAS job locks, backup programs), sets the RTC wake
  alarm (`rtcwake -m no`) and powers off or suspends through systemd.
- `modules/idlepower.py`: "When nobody uses it" on the Power schedule page. A thread
  looks once a minute (jobs, tasks, logins, page use, the samples of `metrics.py`, pings)
  and turns the NAS off after enough quiet minutes. What it can't tell counts as in use.
- `modules/apitokens.py` + `auth.api_token`: API tokens (`Authorization: Bearer tn_...`).
  A token request gets a cookie-less session of its owner's (`auth.token_session`, used by
  app.py's session interface); read-only tokens get GET only and no Socket.IO login. An administrator's read-only
  token is treated as a regular user with view on every section (`auth.look_only_admin`:
  `is_admin()` is false, `roles.level` gives view capped at `grantable`, app-level GETs
  stay open), so it reads what a role could and no more.
  Only a SHA-256 of a token is stored.
- `modules/tgt.py` + `modules/lio.py`: Sharing › iSCSI Targets, served by tgt or by LIO,
  the kernel's own target (the `backend` setting: tgt, the default, lio, or auto, which is
  tgt unless only LIO can run; the feature installs both). LIO stays opt-in until it stops
  crashing Debian 13's kernel when a target is made again under a reconnected initiator. LIO's targets are rtslib's JSON (`/etc/thothnas/lio.json`), loaded at boot by
  `thothnas-lio.service` with targetctl and changed in place with rtslib, so only targets
  that changed are made again. CHAP logins are columns both write; LIO allows initiators
  by name only.
- `modules/s3.py`: Sharing › S3 storage, Versity Gateway's Docker image run by
  `thothnas-s3.service` with host networking (so the firewall applies), guarded by
  the `docker` feature. Its admin API is on loopback and reached with `docker exec`,
  keys passed by environment; users and bucket owners live in the database and are
  synced to the gateway after each start.
- `scheduler.py`: builds `/etc/cron.d/thothnas` from database rows.
  `jobrunner.py` is the cron entry point (`jobrunner.py <kind> <id>`).
- `ansible_runner.py` + `ansible/<area>/*.yml`: playbooks for system changes, run with
  `run_playbook()`. The package depends on `ansible-core` only: use its built-in modules,
  nothing from collections such as `community.general`.
- `modules/<name>.py`: one blueprint per section, mounted at `/<name>`.
  `modules/svc.py` holds shared helpers: prefixed settings, systemd on/off,
  running commands (`capture`, `systemctl`), atomic file writes (`write_file`),
  systemd quoting (`sd_quote`), log tails, job locks and results. `db.py` has the
  row helpers (`save_row`, `get_row`, `insert_row`, `update_row`).
- `templates/<name>/`: Jinja pages that extend `base.html`. The sidebar lives in
  `templates/base.html`.
- `static/js/main.js`: shared frontend helpers (`get/post/put/del`, `showToast`,
  `openModal`, `confirmDialog`, `esc`, `runTask`, `pickPath`, ...). Plain JS with no build step.
  A page's own buttons go in the page, in the header of the card they act on (or a
  `.page-bar` above the content), never in the title bar.
  Fields for user or group names get `data-account` (the account picker), new
  passwords `data-genpass` (show and random-password buttons).
- `modules/guide.py`: the user guide (`docs/user-guide/`) in the web UI, its
  search, and the help panel the `?` in the top bar opens. `HELP` maps each
  page's blueprint to its guide section.
- `bin/tn-firstaid`: the console repair tool for when the web UI can't be reached
  (linked as `/usr/sbin/tn-firstaid`). It imports the app's own code, so keep it
  in step when the server settings, network or login rules change.
- `bin/tn-*`: helper scripts that modules call. The KVM ones are renamed copies
  of the openmediavault-kvm scripts; `tn-microvm-*` come from openmediavault-microvm
  and read their settings from the JSON files `modules/microvm.py` writes to
  `/etc/thothnas/microvm/`.
- `vendor/nvmet`: the nvmetcli library (Apache-2.0; see `vendor/nvmet/README`).
- `packaging/debian/`, `build-deb.sh`: the `.deb` package (`./build-deb.sh 1.2.3`
  builds `dist/thothnas_1.2.3_all.deb`). It adds ThothNAS's own apt repository
  (`packaging/thothnas.sources`); the tests build with `--no-repo`.
  The release notes are `packaging/debian/changelog` (Debian's format, plain
  language); a release build must match its newest entry.
  `packaging/repo/publish.sh` adds builds to that repository (reprepro) and rsyncs
  it to the web server; release candidates are `1.0.1~rc1`, `~rc2`, ...
  (the earlier `1.0.0+testN` builds sort below them)
  `build-iso.sh` builds an amd64 install ISO from Debian's netinst or Ubuntu
  Server's ISO (`packaging/iso/`: the installers' answers and `late.sh`, which
  installs the package at the end of setup), only locally, not published.

## Adding or changing a section

Follow an existing module. `modules/iperf3.py` is small and shows the full pattern.
`docs/developer/` (the developer handbook) walks through each step in detail,
in `02-adding-a-section.md`, and explains the parts that span the whole system.

1. Create the blueprint in `modules/<name>.py`, then import and register it in
   `app.py` with `url_prefix="/<name>"`.
2. If it needs packages, `register(Feature(...))` at import time and call
   `guard_blueprint(bp, "<id>")`. Mark its description and notes (and its name,
   unless that's a product's name) with `N_()`. Never install packages up front. The Features page
   installs them as a `thothnas-feature-<id>` metapackage and uninstalls them later
   without purging.
3. Put tables in `init_db()` with `CREATE TABLE IF NOT EXISTS`. Add new columns to
   existing tables with `_add_column(...)`, never by changing the original `CREATE`.
4. Store simple settings as prefixed keys in the `settings` table
   (`svc.settings` / `svc.save_settings`).
5. For scheduled jobs, add the query to `sync_cron()` and a handler to
   `jobrunner.py`. Validate cron expressions with `valid_cron`.
6. If it writes system files, register a restore step at the end of the module
   (`register_apply(...)` from `restore.py`, see `docs/developer/06-config-backup.md`) so a
   configuration restore rewrites them; `tests/test_restore_steps.py` checks this.
7. If it listens on the network, call `svc.register_listener(...)` and apply the
   chosen interfaces (`modules/samba.py` by name, `modules/sftp.py` by address).
   Add its ports to `services()` in `modules/firewall.py`, or the firewall blocks it.
8. Add a sidebar entry in `templates/base.html`. Optional sections use
   `data-feature`/`data-missing` like the existing ones.
9. If you add a new top-level file or directory, add it to the `cp` list in
   `build-deb.sh`.
10. Add `tests/test_<name>.py` (see Testing): what the section accepts and refuses,
    the files it writes, and its routes.
11. Describe the page in the user guide (`docs/user-guide/`, plain language for a
    home NAS owner), and add its blueprint to `HELP` in `modules/guide.py` so its
    help button opens that section (a `###` per tab, named like the tab, narrows
    it). A new page also needs a line in `SHOTS` in
    `docs/user-guide/tools/shots.py`; `docs/user-guide/tools/README.md` has how to
    take the screenshots again. `tests/test_guide.py` checks the links and `HELP`.

## Conventions

- Pass argument lists to `subprocess.run`, never `shell=True` with user input.
  Validate names, hosts and paths with regexes before they reach a command,
  config file or playbook.
- Routes return JSON and errors as `{"error": "..."}` with a 4xx/5xx status.
  The `api()` helper in the frontend throws that message.
- Never pipe a download into a shell or unpack it as it arrives. Download to a file over
  HTTPS and check it against a published checksum or signature before using it
  (`bin/tn-verify-download` in scripts); where there is none, say so in a comment. The
  one-line install (`packaging/install.sh`) is the only exception.
- Secrets (passwords and their hashes, keys, tokens, addresses that hold one) never go in
  command-line arguments, which everyone can see in `ps`, or in logs, task output or error
  messages. Pass them on stdin, in the environment or in a root-only file
  (`svc.write_file(..., 0o600)`). A page shows one only to the person it's for, such as a
  new API token.
- Temporary files come from `tempfile` or `mktemp`, never a fixed name in `/tmp`.
- Shell scripts quote their variables, check their arguments, and never `eval` text from
  outside. They use `set -e`, or check each command that matters when the script has to
  carry on after a failure.
- New files and folders get the narrowest permissions that work, never 777.
- Docstrings and comments are short and explain *why*. Match the style of the
  surrounding code. Don't add frameworks or JS build tooling.
- Root's work in folders other people can write to (the file browser) goes through
  `modules/safefs.py`: the path is opened without following links and the work is done
  relative to the folder opened, so swapping a folder for a link between the check and
  the work makes it fail instead of landing where the link points.
- When ThothNAS writes a shared system file (such as `/etc/fstab` or exports), it
  only changes the lines it marked as its own.
- A disk shared over the network (iSCSI Targets, NVMe over TCP) belongs to the client.
  A section that shares block devices registers them with `blockdev.register_exports`, and
  every page that picks, formats or mounts disks leaves out what `blockdev.exported()`
  lists (see `docs/developer/04-system-integration.md`). Devices kept in a configuration
  are saved as `blockdev.stable_path(...)`, never a kernel name like `/dev/sdb`.
- Backups never go into a folder the write cache (`modules/writecache.py`) keeps in
  memory. A section that writes backups to a local folder checks it with
  `svc.backup_dest_error(path)` when saving, and registers its destinations with
  `svc.register_backup_dests(...)` so the write cache refuses to cache them.
- Write UI text in plain language for a home NAS owner. On a page converted to
  translations (`CONVERTED` in `tests/test_i18n.py`), new text is marked: `{{ _() }}` in
  HTML, `_()` in its scripts and Python replies, whole sentences with named placeholders,
  and names that are never translated in `translate="no"`. Logs and task output stay English.
- New files start with the same GPL-3.0-only header (`Copyright (c) 2027 Aaron Murray`,
  `SPDX-License-Identifier: GPL-3.0-only`) as `bin/`. Code from third parties keeps
  its own license and needs a license check first.

## Testing

- `tests/run-all.sh` runs everything in stages: `code` (every file compiles or parses,
  then `run-unit.sh`), `local` (the e2e read tier against the ThothNAS running here;
  changes nothing), `security` (`tests/security/run.sh`) and `vm` (`tests/vm/run.sh`).
  `--no-vm`, `--no-security`, `--remote HOST`, `-k
  SECTION`, a stage name to run only that one; `vm/run.sh`'s own options (`--os`, `--keep`...)
  go to it, and what comes after `--` to the test script in the VM (`--features auto`).
- `tests/run-unit.sh` runs every unit test file and sums them up (`tests/run-unit.sh nfs
  proxy` runs only those, `-v` names each test). They need no root and no VM, take
  under a minute, and are the first check after any change. New test files import
  `tests/support.py` first: a scratch database, an app with a section's blueprint, a
  logged-in client, tasks run in place (`InlineTasks`) and a fake `subprocess.run`
  (`FakeRun`). Files written go to a scratch folder (patch the module's path
  constant). The files: `test_share_server.py` (`bin/tn-share-server`),
  `test_notify.py` (notifications, with a local webhook and SMTP server),
  `test_dedupe.py` and `test_cleanup.py` (Files › Duplicates and › Clean up, on
  scratch files), `test_packages.py` (what Updates › Clean up offers to remove),
  `test_firewall.py` (the rules, checked by nftables in a namespace of its own when it
  can), `test_restore_steps.py` (every section has a configuration restore step),
  `test_systems.py` (one system run from another, with a second server in the same
  process), `test_listen.py` (HTTPS tried on the HTTP port kept out of the log),
  `test_svc.py` (the shared helpers in `svc.py` and `db.py`, and the
  fingerprinted static files), `test_snapshots.py` (snapshot names, pruning, Previous Versions, the Btrfs
  and ZFS job routes), `test_guide.py` (the user guide's links and pictures, a help
  section for every sidebar page), `test_firstaid.py` (`tn-firstaid network`: fixed
  addresses, a replaced card, the network fixed for now or taken over), `test_twofactor.py` (codes, recovery codes, login
  steps, the lockout), `test_regular_users.py` (regular users' sign-in, access check,
  tasks, share links and folders; also `modules/asuser.py` when run as root),
  `test_downloads.py` (downloads checked against their checksum, secrets kept out of command
  lines), `test_dockerpull.py` (the image download bars), `test_scripts.py` (script files root's alone), `test_kernel_headers.py`
  (`bin/tn-kernel-headers`: the headers package DKMS builds with, for Debian,
  Proxmox, Armbian and Raspberry Pi kernels), `test_imageupdates.py` (newer Docker
  images, against a fake registry), `test_confighistory.py` (Config changes on a
  scratch `/etc`), `test_proxy.py` (the reverse proxy's nginx configuration, `nginx -t`
  when nginx is there, and its login), `test_websecurity.py` (other sites' requests,
  logins ended at sign-out, where the login page sends a browser on, toasts as text,
  wrong-password throttling, PAM asked through `bin/tn-pam-check`, the login cookie behind an HTTPS
  proxy), `test_filebrowser.py` (an administrator's work on a
  symlink touches the link, never what it points to; uploads not written through
  one; a folder swapped for a link mid-work stops the work; folder names in the path
  bar can't run script; copies onto FAT and exFAT, which refuse modes and links, as root on real images),
  `test_dialogs.py` (which changes in a dialog count as unsaved; every `confirmDialog` awaited),
  `test_filetools.py` (Files › Search: which results can be deleted, never a folder, a
  system file or a link's target),
  `test_nfs.py` (clients, paths and options, ThothNAS's block of `/etc/exports`,
  importing hand-made exports), `test_scheduler.py` (the cron file from every
  section's jobs, nothing injected through a schedule, a jobrunner handler for every
  kind), `test_catchup.py` (schedules read as cron does, what counts as missed, each run once),
  `test_avahi.py` (`avahi-daemon.conf` changed in place, announcement files, a service's port
  followed), `test_mergerfs.py` (pools and their mount units), `test_wireguard.py`
  (keys, config files, reading a provider's .conf, checking a connection),
  `test_remotemount.py` (SMB, NFS, WebDAV and rclone units and credentials),
  `test_snapraid.py` (snapraid.conf, the AIO settings as bash reads them),
  `test_luks.py` (crypttab, keys kept out of command lines, against a fake
  cryptsetup), `test_filesystems.py` (fstab entries and block, taking over a line,
  the checks before formatting or wiping), `test_movepaths.py` (moving a mount point:
  paths rewritten folder by folder, every section's registrations rewritable, the
  move's checks, putting back on failure, the old-place symlink), `test_network.py` (host name, /etc/hosts,
  DNS, interfaces, netplan, Wi-Fi networks, scans and importing them), `test_netlosses.py` (what
  a take-over would lose, a netplan file changed by hand), `test_networkmanager.py` (the Network
  page on NetworkManager, against a stand-in nmcli), `test_undo_pending.py` (a change that wasn't
  kept is undone after a restart too), `test_samba.py` (smb.conf, checked by testparm when
  it's there; recycle bins), `test_rsync.py` (job commands and checks, the rsync
  server), `test_borgbackup.py` (borg's environment, backup runs, the authorized_keys
  block for clients), `test_restic.py` (runs, retention, the REST server's drop-in),
  `test_kvm.py` (virt-install arguments, VM names, backup jobs), `test_vmmigrate.py`
  (moving a VM to a second server in the same process), `test_containerd.py`
  (moving containerd's folder, going back on failure, its drop-in), `test_compose.py`
  (stack files, placeholders, deleting a stack's folder, the global env file),
  `test_diskpage.py` (Storage › Disks: health, SMART reports and self-tests, which tabs a role
  gets), `test_spindown.py` (Disk power and `bin/tn-spindown`'s loop), `test_diskbench.py`,
  `test_ddns.py` (what each provider is sent, when an update happens), `test_powersched.py`
  (wake times, waiting while busy, never off without a needed alarm), `test_idlepower.py` (what counts as in use, the quiet time
  and its hours), `test_apitokens.py`
  (token logins, read-only tokens, revoking), `test_terminal.py` (shells kept after the page
  is left and reattached with their output, dialog consoles ending with the dialog, other
  logins kept out, big pastes, how a shell is ended, what it inherits, the reaper, its settings,
  the bottom panel's page cost), `test_features.py` (a feature's slow
  checks kept a minute for the sidebar), `test_s3.py` (the gateway's unit and env,
  syncing users and bucket owners), `test_i18n.py` (the language a request gets, the
  pseudo-language, a catalog made with `translations/tool.py` used by Python, templates
  and the browser, every word marked on the converted pages), `test_roles.py` (every blueprint in the roles
  table, levels, capping, `@operate` routes take an id, tokens follow roles), `test_roles_sweep.py`
  (every GET of every section a role can reach, as a viewer: no secret in the reply, nothing
  written; opening a section in `SECTIONS` puts its routes under it; then every GET of every
  section with an administrator's look-only token: no secret, and only what a role could view), `test_deleted_accounts.py`
  (a deleted user or group taken out of Samba shares, proxy hosts, SSH's AllowGroups and roles,
  never leaving a list empty where empty means everyone), and
  one file each for MicroVMs, bcachefs, APT repositories (`test_aptrepos.py`), the APT
  mirror, the write cache's settings (`test_writecache.py`), Updates, automatic
  updates (`test_autoupdate.py`), Kernel, Cloud sync, SSH and SFTP (`test_ssh.py`),
  DietPi's settings and its own updates (`test_dietpi.py`),
  RAID (`test_mdadm.py`), LVM, ClamAV, USB backup, iSCSI targets and NVMe over TCP
  (`test_blockshares.py`), rsnapshot, System backup and Timeshift
  (`test_systembackups.py`), Services & Logs and Processes (`test_services.py`), the
  shared disk helpers, the USB rule and iSCSI Disks (`test_disks.py`), and NUT, TFTP, anacron,
  MiniDLNA and cpupower together (`test_smallsections.py`).
- `tests/security/run.sh`: security scanners in throwaway Docker containers, with the
  checkout mounted read-only: gitleaks over the git history, Bandit, Semgrep, ShellCheck,
  ansible-lint, Trivy on the Debian packages ThothNAS depends on, and OSV on
  `static/vendor` (listed in `tests/security/vendor.json`; update it with the library).
  It fails only on findings missing from `tests/security/baseline.json`. Fix new
  findings, or accept them with `--update-baseline` and give a reason in their
  `note`. Needs Docker and the network, no root; `tests/security/README.md` has the rest.
- `tests/test_writecache_tool.py`: tests `bin/tn-writecache` itself (mount, flush,
  unmount, failure paths) as root on a machine with the write cache turned on. The
  disposable `writecache` test runs it on the server for each backing.
- `tests/test_thothnas.py`: an end-to-end test of a running instance over HTTP, in
  tiers: `--tier read` changes nothing, `crud` (the default) creates and removes
  database objects, and `system` makes real but reversible system changes. Use
  `-k <section>` to pick sections. It needs credentials (`--user` with
  `THOTHNAS_PASSWORD`) or root (HMAC via `/etc/thothnas.secret`). Ask before running
  the `system` tier.
- `tests/vm/run.sh`: builds the `.deb`, installs it on a throwaway Debian 13 VM with
  spare disks and runs `test_thothnas.py` there with `--tier disposable` (installs every
  feature, runs everything, uninstalls them). Arguments after `--` go to the test script;
  `--features auto` (or `--features samba,nfs`) installs only what the selected `-k` tests
  need, which saves the ~25 minutes of installing every feature. `--os` picks the
  release (`debian-13`, the default, `debian-14`, `debian-sid`, `ubuntu-26.04`, `ubuntu-26.10`...;
  `--ubuntu` is `ubuntu-26.04`; `dietpi` (`--dietpi`) is DietPi on Debian 13, set up through its
  `dietpi.txt`), using daily images for releases not out yet. ThothNAS
  supports released Debian versions from 13 (also as DietPi) and Ubuntu LTS from 26.04 only (feature installs
  refuse older releases); `--os` refuses older ones but allows testing newer, unsupported ones.
  Needs KVM access. It never touches the host, so no need to ask first.
  `--remote [USER@]HOST` (or `THOTHNAS_VM_REMOTE`) runs it on a faster machine over
  SSH: the `.deb` is built here, the VM and tests run there, logs come back.
  `tests/vm/README.md` documents every option, with examples and how to debug a failure.
- `tests/container/run.sh`: the same tests in a throwaway Docker container (systemd
  running, not privileged) of another architecture (`--arch`, armhf by default), for
  32-bit ARM without a board. It shares the host's kernel, so no disks, kernel modules or
  host-only features, and a few tests fail in any container (`--arch arm64` to compare).
  Needs Docker (the docker group will do), no root; `tests/container/README.md` has the rest.
- `tests/vm/test-install-script.sh`: runs `packaging/install.sh` (the one-line install)
  on a plain Debian 13 or Ubuntu 26.04 cloud image, installing the package from the apt
  repository on the web, then checks the result and logs in. The user runs it with sudo.
- `tests/vm/test-iso.sh --iso FILE`: installs from a `build-iso.sh` ISO in a throwaway
  amd64 VM (as a USB stick or CD; `--firmware uefi|bios|secureboot`), checks the
  installed system and runs `test_thothnas.py --tier read` on it. It never touches the
  host. On a host that isn't amd64 use `--remote [USER@]HOST`.
- `tests/hw/run.sh`: the same tests on a real machine kept for testing (the user's
  Helios64), run as root from a checkout on that machine. It installs the `.deb` there
  and gives the tests only the spare disks listed in `/etc/thothnas-hwtest.conf`
  (`--spare-disks`). The `hardware` section (SMART, sensors) runs only there. The user
  runs it; `tests/hw/README.md` has the setup.
- At minimum, run `python3 -m py_compile` on the files you touched. Most code expects
  root and real hardware, so if you couldn't verify something on a real system, say so.
