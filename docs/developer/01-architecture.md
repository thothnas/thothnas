# 1. How ThothNAS is built

ThothNAS is one Flask application that runs as root and manages the machine
it runs on. It keeps its own settings in SQLite and writes the system's
configuration files from them; it installs packages only when the owner turns
on a feature; and its pages are server-rendered templates with plain
JavaScript, with no build step.

## The process

- `thothnas.service` runs `/opt/thothnas/app.py` as root. Being root is the
  point: it formats disks, writes `/etc/fstab`, adds users and restarts
  services. So every route is behind a login, and every value from the browser
  is checked before it reaches a command or a file.
- Logging in uses PAM (`auth.py`, through `bin/tn-pam-check`, so the delay after
  a wrong password doesn't hold up the server) and is limited to members of the `thothnas`
  group. A session ends after `session_timeout` minutes without use. Signed
  HMAC links log in root's tools and tests without a password.
- The web server is werkzeug through Flask-SocketIO (in threading mode; the
  socket carries the terminal). With `[server] interfaces` set, ThothNAS opens
  one socket per address of those interfaces instead (`modules/listen.py`).
- `thothnas-share.service` is a second, small server for share links
  (`bin/tn-share-server`), so links can be open to the internet while the web
  interface isn't.

At start, `app.py` runs `init_db()` (creating and upgrading tables), rebuilds
the cron file (`sync_cron()`), and starts the threads below before serving.

| Thread | Module | Does |
|---|---|---|
| Notification sender | `modules/notify.py` | Sends queued notifications, retries for a day, builds summaries |
| Metrics sampler | `modules/metrics.py` | One sample a minute for the dashboard graphs |
| Listen watcher | `modules/listen.py` | Rewrites services that bind addresses when addresses change |
| Firewall watcher | `modules/firewall.py` | Rebuilds the rules when ports, features or networks change |
| Legacy migration | `features.py` | One-off bookkeeping for installs older than features |
| Tasks | `tasks.py` | One thread per background task (below) |

## Files on the system

| Path | What |
|---|---|
| `/opt/thothnas/` | The application, from the package |
| `/etc/thothnas.conf` | Server settings, `[server]`: `host`, `interfaces`, `port`, `use_https`, `ssl_cert`, `ssl_key`, `allowed_group`, `user_logins`, `session_timeout`, `trusted_proxies` (reverse proxies whose X-Forwarded-Host is believed, besides loopback and ThothNAS's own), ... (`config.py`) |
| `/etc/thothnas.secret` | The session and HMAC secret, made on first start |
| `/etc/thothnas.db` | Everything else ThothNAS knows: sections' settings, jobs, users' preferences, the error log, notifications, metrics |
| `/etc/thothnas/` | Files sections keep: keys, themes, microVM settings, ... |
| `/etc/cron.d/thothnas` | Generated from the database by `scheduler.py` |
| `/var/log/thothnas-*.log` | Job and section logs |

## A request

```
browser ── get('/example/api/state') ──▶ SignedRequests (systems.py)
                                          └─ app.py
                                               └─ example_bp (url_prefix="/example")
                                                    ├─ check_access (auth.py): 403 for a regular user, unless marked for_users
                                                    ├─ guard_blueprint: 409 if the feature isn't installed
                                                    ├─ @login_required: redirect to /login otherwise
                                                    └─ route: reads the database or the system, returns JSON
long work:  route ── start_task(title, fn) ──▶ {"task": id}
            browser ── followTask(id) ── polls /tasks/api/<id> ──▶ output shown live
cron:       /etc/cron.d/thothnas ──▶ jobrunner.py example <id> ──▶ modules/example.run_scheduled()
```

- **Who may use what.** Members of the `thothnas` group (`[server]
  allowed_group`) are administrators. Anyone else with a normal login account
  (a uid in `login.defs`' range and a real shell) is a *regular user*: they
  may sign in too when `[server] user_logins` is on (it is off by default), but `check_access` in `auth.py` refuses every page and route
  that isn't marked `for_users` (a blueprint, or a single view), so a new
  section is for administrators only unless it says otherwise. Regular users
  get the file browser, their own share links and tasks, and the parts of
  Settings for their own account. Their file work runs with their own
  permissions (`modules/asuser.py`), so the kernel decides what they can open.
- **Sections.** Each page is a blueprint in `modules/<name>.py` mounted at
  `/<name>`, with its template in `templates/<name>/`. A page route renders the
  template; everything else is JSON under `/<name>/api/`.
- **Errors.** A route answers `{"error": "..."}` with a 4xx/5xx status, and
  the page shows the message. Those replies, crashes, failed tasks and failed
  cron jobs are recorded on the Errors page by hooks in `app.py`, `tasks.py`
  and `jobrunner.py`, so a section needs no code for it.
- **Config changes.** `modules/confighistory.py` keeps /etc in a git
  repository (`/var/lib/thothnas/config-history`). Hooks in `app.py`
  (an administrator's POST/PUT/DELETE), `tasks.py` and `jobrunner.py` take a
  snapshot before and after, so every change is put down to what made it.
  Work in a thread of its own (a watcher) wraps itself in
  `confighistory.recording(label, "background")`, like `firewall.refresh`.
  Files only root can read are kept as a checksum, never copied, unless
  `READABLE` lists them as plain settings; password values (`MASKS`) are
  replaced before anything is stored. A section that writes a root-only
  settings file with a new kind of password line extends both.
- **Tasks.** Work that takes more than a moment runs in a thread
  (`tasks.start_task`). Its output is kept in memory and followed by the page;
  tasks don't survive a restart of the server.
- **Cron.** Scheduled jobs are rows in the database. `sync_cron()` writes one
  line per job, each running `jobrunner.py <kind> <id>`, which calls the same
  function as the page's "Run now" button. cron skips what was due while the
  NAS was off: jobs with `catchup` set are started later by a thread
  (`modules/catchup.py`), in a systemd unit of their own.
- **Signed requests.** Requests passed on from another ThothNAS are checked
  by `SignedRequests`, WSGI middleware around the app ([Running other
  systems](05-systems.md)).

## How the system is changed

From lightest to heaviest:

1. `subprocess.run` with an argument list, for reading state and one-off
   commands.
2. Scripts in `bin/tn-*`, for long logic, work shared with cron, or what's
   simpler in shell.
3. Ansible playbooks in `ansible/<area>/`, run locally with `run_playbook()`,
   for packages and services. Only `ansible-core` and its built-in modules.

Configuration files are written from Python, from the database, by the
section that owns them. That one rule is what makes a configuration backup
possible: put the database back, ask every section to write its files again,
and the system is as it was ([Configuration backup](06-config-backup.md)).
Files shared with other programs (`/etc/fstab`, `/etc/exports`) are edited
only in the lines ThothNAS marked as its own.

## Features

Most sections need packages the base install doesn't have. A section
registers a `Feature` naming them; the Features page installs them as a
generated metapackage, `thothnas-feature-<id>`, and uninstalls it later
without purging. Until it's installed, the section's pages show an install
card and its API answers 409. See `features.py` and [Adding a
section](02-adding-a-section.md#3-packages-registering-a-feature).

## The module map

| Area | Files |
|---|---|
| App, login, settings | `app.py`, `auth.py`, `config.py`, `prefs.py`, `appearance.py` |
| Database | `db.py` (`init_db`, `get_db`, settings helpers, DB editor) |
| Work | `tasks.py`, `scheduler.py`, `jobrunner.py`, `ansible_runner.py` |
| Features | `features.py` |
| Shared helpers | `modules/svc.py` (settings, services, interfaces, paths, mounts) |
| Whole-system parts | `modules/listen.py`, `modules/firewall.py`, `modules/notify.py`, `modules/errors.py`, `modules/metrics.py`, `modules/snapshots.py`, `modules/configbackup.py` + `restore.py`, `modules/systems.py`, `modules/guide.py` |
| Sections | the other `modules/*.py`, one per page |
| Front end | `templates/base.html` (sidebar, top bar), `static/js/main.js`, `static/css/main.css`, `static/js/charts.js` |
| Scripts | `bin/tn-*`; `bin/tn-firstaid` is the console repair tool |
| Third-party code | `vendor/` (each with its own license) |
| Docs | `docs/user-guide/` (shown in the web UI), `docs/developer/` (this handbook) |
| Packaging | `build-deb.sh`, `packaging/` |
| Tests | `tests/` ([Testing](08-testing.md)) |
