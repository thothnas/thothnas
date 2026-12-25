# 2. Adding a section

This chapter walks through adding a new section to ThothNAS: a page in the
sidebar, its API, the packages it needs, its database tables, and optionally
scheduled jobs and Ansible playbooks. `AGENTS.md` has the short checklist; this
is the long version. The page itself has a chapter of its own,
[The page](03-the-page.md).

The running example is `modules/iperf3.py`. It is small and uses every piece:
a feature with packages, prefixed settings, a systemd service, a table of jobs,
cron, and background tasks. Keep it open while you read.

Throughout, `example` stands for your section's name. Use the same lower-case
name for the module, the blueprint, the URL prefix, the template directory, the
feature id and the settings prefix.

## Contents

1. [How a request flows](#1-how-a-request-flows)
2. [The module and blueprint](#2-the-module-and-blueprint)
3. [Packages: registering a Feature](#3-packages-registering-a-feature)
4. [Database tables](#4-database-tables)
5. [Settings](#5-settings)
6. [Routes and validation](#6-routes-and-validation)
7. [Long-running work: tasks](#7-long-running-work-tasks)
8. [Changing the system: subprocess, helpers and Ansible](#8-changing-the-system-subprocess-helpers-and-ansible)
9. [Scheduled jobs](#9-scheduled-jobs)
10. [The page and the sidebar](#10-the-page-and-the-sidebar)
11. [Help and the user guide](#11-help-and-the-user-guide)
12. [What else to hook into](#12-what-else-to-hook-into)
13. [Packaging and tests](#13-packaging-and-tests)
14. [Checklist](#14-checklist)

## 1. How a request flows

```
browser ── get('/example/api/state') ──▶ app.py
                                          └─ example_bp (url_prefix="/example")
                                               ├─ check_access: 403 for a regular user, unless marked for_users
                                               ├─ guard_blueprint: 409 if the feature isn't installed
                                               ├─ @login_required: redirect to /login otherwise
                                               └─ route: reads the DB/system, returns JSON
long work:  route ── start_task(title, fn) ──▶ {"task": id}
            browser ── followTask(id) ── polls /tasks/api/<id> ──▶ output shown in #output-modal
cron:       /etc/cron.d/thothnas ──▶ jobrunner.py example <id> ──▶ modules/example.run_scheduled()
```

ThothNAS runs as root, so a route can do anything. That's why every route needs
`@login_required` and every value from the browser is checked before it's used.

Not everyone who logs in runs the NAS. Members of the `thothnas` group are
administrators; other people with a login account are *regular users*, and
`check_access` (`auth.py`, run before every request) refuses them anything not
marked for them. A new section needs nothing for that: it's for administrators.
Only if regular users should use it:

- `for_users(Blueprint(...))` opens a whole blueprint, `@for_users` (under
  `@login_required`) one view, and `@admin_required` takes a view of an open
  blueprint back.
- In an open blueprint, show regular users only their own rows (`creator`,
  `session["username"]`), and do their file work as them: `as_user(creds)`
  and `user_cmd(creds, cmd)` from `modules/asuser.py`, as `modules/filebrowser.py`
  does. Running as root, nothing else stops them reading `/root`.
- In templates, `is_admin` says which one is looking.

## 2. The module and blueprint

Create `modules/example.py`. New files start with the GPL header used in `bin/`,
then a short docstring that says what the section does for the user:

```python
#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Example: what this section lets a NAS owner do, in a sentence or two."""

import re
import subprocess

from flask import Blueprint, jsonify, render_template, request

from auth import login_required
from db import get_db, get_row, save_row
from features import Feature, guard_blueprint, register
from modules import svc
from tasks import start_task, task_response

example_bp = Blueprint("example", __name__)

SERVICE = "example"
PREFIX = "example_"
DEFAULTS = {"enabled": "0"}
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


@example_bp.route("/")
@login_required
def index():
    return render_template("example/index.html")
```

Register it in `app.py`, next to the others:

```python
from modules.example import example_bp
...
app.register_blueprint(example_bp, url_prefix="/example")
```

The blueprint name (`"example"`) is what templates use in
`url_for('example.index')` and `request.blueprint == 'example'`.

## 3. Packages: registering a Feature

If the section needs Debian packages, never install them up front and never add
them to the ThothNAS `.deb`. Declare them as a `Feature` at import time instead.
The Features page installs them on demand as a generated metapackage,
`thothnas-feature-example`, and can uninstall them later (removed, not purged,
so config and data are kept). `features.py` explains the details.

```python
def _in_use() -> str:
    # Why the feature can't be uninstalled right now, or "" if it can
    return "the example service is running; turn it off first" if svc.active(SERVICE) else ""


FEATURE = register(Feature(
    id="example", name="Example", section="Network", icon="fa fa-cube",
    description="One plain sentence a home NAS owner understands.",
    packages=["example-server"],
    install_recommends=False,
    off_after_install=SERVICE,
    in_use=_in_use,
))
guard_blueprint(example_bp, "example")
```

`guard_blueprint` puts the whole section behind the feature: while it's missing,
pages show an "install" card (`templates/features/missing.html`) and every
`/api/` route answers 409 with an error, so routes never fail on a missing
command. For a single route on a blueprint that otherwise works without the
feature, use the `@requires_feature("example")` decorator instead.

The `Feature` fields you'll use most:

| Field | Use it for |
|---|---|
| `packages` | Debian package names. Changing the list later marks installs as outdated, and installing again updates them. |
| `install_recommends` | `False` when Recommends would pull in something unwanted (a mail server, say). List what you do want in `packages`. |
| `services` | systemd units to enable and start after install. |
| `off_after_install` | The unit (or list of units) the package starts that stays off until the user turns it on in ThothNAS. It runs `sharing/service_off.yml` as the `post_install` step, so don't set both. |
| `post_install` | A task file under `ansible/`, for anything else after the packages are installed. |
| `pre_install` | A task file run before apt, for example to add a third-party repository. It may set `extra_packages`. |
| `post_uninstall` | Cleanup after removal. |
| `hook_vars` | Variables for those task files: a dict, or a function returning one. |
| `in_use` | Blocks uninstall while something still depends on the feature. |
| `ready` | When the section works without every package (Compose works with `docker.io` or `docker-ce`). |
| `unavailable` | Returns why the feature can't be installed on this system at all, or `""` (bcachefs on anything but Debian). |
| `host_only` | What the feature needs that only the host has, such as `"the disks themselves"`. In a container (LXC, Docker...) it can't be installed, and the Features page says why. |
| `needs_device` | A device the host must pass into a container, such as `"/dev/kvm"`. In a container the feature can be installed only once the device is there. |
| `needs_reboot`, `install_note` | Shown to the user when installing. |
| `lives_on` | For features without their own page, e.g. `"System Backup › Snapshots"`. |

If the section needs nothing beyond what ThothNAS already depends on, skip this
step and leave out `guard_blueprint`.

## 4. Database tables

The schema lives in `init_db()` in `db.py`, which runs on every start. Add your
tables to the big `executescript` with `CREATE TABLE IF NOT EXISTS`, under a
comment naming the section:

```sql
-- Example: things the user saved
CREATE TABLE IF NOT EXISTS example_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    cron TEXT,
    enabled INTEGER DEFAULT 1,
    comment TEXT,
    last_result TEXT,
    last_run DATETIME
);
```

Once a table has shipped, never edit its `CREATE`: existing installs already have
the table and won't see the change. Add new columns at the end of `init_db()`:

```python
_add_column(conn, "example_items", "email", "INTEGER DEFAULT 0")
```

Use `get_db()` as a context manager. It commits on success, rows behave like dicts
(`row["name"]`, `dict(row)`), and foreign keys are on. Always pass values as `?`
parameters. Only build SQL text from column names your own code chose, as
`save_job` in `iperf3.py` does.

Name tables `<section>_<things>`. The database editor (`/db/`) shows them
automatically.

## 5. Settings

Simple on/off and single-value settings don't need a table. Keep them as prefixed
keys in the `settings` table with the helpers in `modules/svc.py`:

```python
svc.settings(PREFIX, DEFAULTS)                  # {"enabled": "1"}, falling back to DEFAULTS
svc.save_settings(PREFIX, {"enabled": True})    # bools are stored as "1" / "0"
```

Values come back as strings. Only keys listed in `DEFAULTS` are returned.

## 6. Routes and validation

Conventions every route follows:

- `@login_required` on every route. Routes are for administrators unless
  marked `for_users` (see [How a request flows](#1-how-a-request-flows)).
- Page routes return `render_template(...)`. API routes live under `/api/` and
  return JSON. The feature guard relies on that `/api/` in the path.
- Errors return `jsonify({"error": "..."}), <4xx/5xx>`. The frontend's `api()`
  helper throws that message, and pages show it with `showToast`. Write it as a
  short, plain sentence for the user ("enter the server's host name or address").
- Failures land on the Errors page (`modules/errors.py`) without any code in
  your module: `{"error": ...}` replies with a 4xx/5xx status, `{"ok": false,
  "stderr": ...}` replies, crashes, failed tasks and failed scheduled jobs are
  all recorded. Anything else that fails out of sight can call
  `errors.record(source, title, message, detail)` itself.
- Read request bodies with `request.get_json(silent=True) or {}`.
- Check every value before it reaches a command, config file or playbook: regexes
  for names, hosts and paths, ranges for numbers, `valid_cron` for schedules.

A common shape is one `_values()` function that cleans a request body and raises
`ValueError` with a message for the user, shared by create and update:

```python
def _values(d):
    v = {"name": str(d.get("name", "")).strip(), "cron": str(d.get("cron", "")).strip(),
         "enabled": 1 if d.get("enabled", True) else 0, "comment": str(d.get("comment", "")).strip()}
    if not NAME_RE.match(v["name"]):
        raise ValueError("use letters, numbers, dots, dashes and underscores for the name")
    if v["cron"] and not valid_cron(v["cron"]):
        raise ValueError("the schedule is not a valid cron expression")
    return v


@example_bp.route("/api/items", methods=["POST"])
@example_bp.route("/api/items/<int:item_id>", methods=["PUT"])
@login_required
def save_item(item_id=None):
    try:
        v = _values(request.get_json(silent=True) or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if save_row("example_items", item_id, v) is None:
        return jsonify({"error": "it was deleted meanwhile; reload the page"}), 404
    sync_cron()
    return jsonify({"ok": True})
```

`db.py` has the row helpers: `save_row(table, id, values)` updates a row, or
inserts one when `id` is `None`. `get_row(table, id)` returns a row as a dict.
Inside a transaction of your own, use `insert_row(conn, table, values)` and
`update_row(conn, table, id, values)`. They accept plain table and column names
only. Several settings saved together go in one transaction with
`db.set_settings({...})`; `svc.save_settings` already does that.

Give the page one `GET /api/state` route that returns everything it needs in one
response (settings, whether the service is running, the rows, recent log lines).
Then the page has a single `load()` function that it calls again after every change.

## 7. Long-running work: tasks

Anything that can take more than a second or two (installs, backups, scans,
restarts, tests) runs as a background task, so the request returns at once and
the user sees the output live.

```python
@example_bp.route("/api/items/<int:item_id>/run", methods=["POST"])
@login_required
def run_item(item_id):
    row = get_row("example_items", item_id)
    if not row:
        return jsonify({"error": "no such item"}), 404
    return task_response(start_task(f"Example {row['name']}", lambda task: run(row, task.write)))
```

- `start_task(title, fn)` runs `fn(task)` in a thread. `fn` returns an exit code
  (0 or `None` means success). An exception is caught and shown in the output.
- `task.write(text)` appends output. Write your work functions to take a `write`
  callable, not a task. Then cron can call the same function with the job
  runner's `write` (see `run_test` and `run_scheduled` in `iperf3.py`).
- `run_command(task, [...])` and `start_command(title, [...])` in `tasks.py`
  stream a single command's output, and let the user cancel it. Its `lines`
  argument can turn each output line into other text, or into nothing.
- `task.set_progress(key, label=..., current=..., total=...)` shows a progress
  bar above the output, one per key (`status`, `note`, `bytes=True` and
  `state="done"`/`"failed"` are optional). `modules/dockerpull.py` uses it for
  image downloads.
- `task_response(id)` returns `{"ok": true, "task": id}`. The page follows it with
  `runTask(url, body, title, onDone)` or `followTask(id, title, onDone)`.

Turning a systemd service on or off is a task too:

```python
@example_bp.route("/api/settings", methods=["PUT"])
@login_required
def put_settings():
    enabled = bool((request.get_json(silent=True) or {}).get("enabled"))
    svc.save_settings(PREFIX, {"enabled": enabled})
    return task_response(start_task("Example service", lambda task: svc.apply(SERVICE, enabled, task.write)))
```

`svc.apply` enables and restarts the service, or stops and disables it. If the
service fails to start, it writes the last journal lines to the output.

## 8. Changing the system: subprocess, helpers and Ansible

Pick the lightest tool that does the job:

1. **`subprocess.run` with an argument list**, for reading state and one-off
   commands. Never use `shell=True` with anything from the user. Add
   `capture_output=True, text=True`, and a `timeout` for anything that talks to
   the network.
2. **A helper script in `bin/tn-example`**, when the logic is long, needs to be
   shared with cron, or is easier in shell. Give it the GPL header and call it
   with the full path (see `features.BIN_DIR`). New scripts in `bin/` ship
   automatically.
3. **An Ansible playbook in `ansible/example/*.yml`**, for packages and
   services: apt, enabling, starting and restarting systemd units, and several
   steps that should stop at the first failure. Run it with:

   ```python
   from ansible_runner import run_playbook

   res = run_playbook("example/apply.yml", extra_vars={"content": text},
                      on_output=task.write, timeout=600)
   return res["rc"]
   ```

   Playbooks run against `localhost` with `become: true`. Look at
   `ansible/network/takeover.yml` for a small one. Pass data in as
   `extra_vars` (sent as JSON), never by building YAML from strings.

   The package depends on `ansible-core` only, not the much larger `ansible`
   with its collections. Use modules and filters that come with ansible-core
   (`apt`, `systemd`, `command`, `copy`, `file`, ...), nothing from
   `community.general` or `ansible.posix`; do that part in Python or with
   `command` instead. Read facts as `ansible_facts.distribution`, not
   `ansible_distribution` (ansible-core 2.24 drops the old names).

`modules/svc.py` has the small helpers sections keep needing. Use them rather
than writing your own:

| Helper | Does |
|---|---|
| `svc.capture(cmd, timeout=60, env=None, input=None)` | Runs an argument list and returns `(rc, stdout, stderr)` without raising: 127 when the command is missing, 124 when it times out. `input` feeds a secret in rather than putting it on the command line. |
| `svc.systemctl(*args, write=None)` | `systemctl` with its output sent to `write`; returns the exit code. |
| `svc.write_file(path, text, mode=0o644, makedirs=False)` | Writes a file atomically with its mode. A file that already has that text and mode is left alone, so the config history records nothing. Returns whether it wrote. |
| `svc.sd_quote(s, exec_line=True)` | Quotes one argument for a systemd unit: `%` is doubled, and so is `$` on `Exec` lines (the only lines where systemd expands variables). Pass `exec_line=False` for settings such as `RequiresMountsFor=`. |
| `svc.tail(path, lines=300)` | The last lines of a log, read from the end of the file. Use it for the log a page shows. |
| `svc.JobLock(name, lock_dir="/run/lock")` | An `flock` for a job. Use it in a `with` block; `.acquired` is false while the job is already running. |
| `svc.record_result(table, id, rc_or_text)` | Stores a job's `last_result` (an exit code becomes "OK" or "failed (exit code N)") and `last_run`. |

Write config files from Python, not from a playbook: render the text in the
module, write it, then use a playbook (or `svc`) to restart the service. The
code that validates the settings is then the same code that writes them, and a
test can check the result without Ansible.

When ThothNAS writes a file other programs or the user also edit (`/etc/fstab`,
`/etc/exports`, ...), change only the lines it marked as its own and keep the
rest of the file as it was. Files ThothNAS owns outright (such as
`/etc/cron.d/thothnas`) start with a "generated by ThothNAS" comment.

Name logs `/var/log/thothnas-example.log` and anything else on disk with
`thothnas` or `tn-` too.

## 9. Scheduled jobs

Cron jobs are generated, not written by hand. `scheduler.sync_cron()` rewrites
`/etc/cron.d/thothnas` from the database. Each line runs
`jobrunner.py <kind> <id>`.

Cron suits jobs the owner schedules. Something that runs every minute, like
sampling, belongs in a thread in the server instead (`modules/metrics.py`,
`modules/tempmon.py`): cron logs a line for every run and starts Python each time.

1. Store the schedule in a `cron` column (plus `enabled`), and check it with
   `valid_cron` when saving.
2. Call `sync_cron()` after every create, update or delete.
3. Add your rows to `sync_cron()` in `scheduler.py`. For more than a trivial
   query, put a function in your module that returns the lines (as `bcachefs`
   and `clamav` do), and import it inside `sync_cron()` so `scheduler` doesn't
   import every module at load time:

   ```python
   from modules import example
   lines += [_job_line(cron, "example", job_id) for cron, job_id in example.cron_jobs()]
   ```

4. Handle the kind in `jobrunner.py`'s `main()` and add it to the usage docstring:

   ```python
   if kind == "example":
       from modules import example
       return example.run_scheduled(job_id, _write)
   ```

   `run_scheduled` loads the row, runs the same function the "Run now" button
   uses, and returns an exit code. Output goes to `/var/log/thothnas-jobs.log`.
   For a result the owner should hear about, use `notify.send()` (see the next part),
   never `mail`: notifications may go to a phone rather than an inbox.

5. If a missed run is worth making up for (a backup, not a cleanup), offer
   "Run later if missed": a `catchup` column (`_add_column`), the checkbox as in
   `templates/rsync/index.html`, and the kind and table in `TABLES` in
   `modules/catchup.py`.

### Notifications

`modules/notify.py` sends everything the owner should hear about, to the
channels set on System › Notifications (email, ntfy, Telegram, ...), right
away or in a daily or weekly summary as the owner chose for that kind:

```python
from modules import notify

if job["email"] == "always" or (job["email"] == "onerror" and rc):
    notify.send("job", f"Example job '{job['name']}' {'OK' if rc == 0 else 'FAILED'}",
                output, level="error" if rc else "info")
```

- The first argument is one of `notify.EVENTS`; add an entry there for a new
  kind, so the owner can turn it off or move it to a summary. Job results are
  `"job"`.
- `send()` queues and never raises; the server sends and retries for a day.
- For a problem that lasts (a disk filling up, an array missing a disk) call
  `notify.alert(key, event, problem, ok_subject)` from a check registered with
  `notify.register_check()` (see `modules/notifications.py`). It sends when the
  problem starts, reminds while it lasts and says when it's over.
- Shell scripts and other programs use `bin/tn-notify`, which takes `mail`'s
  options (`echo "$out" | tn-notify --event job -E -s "subject"`). A program
  that doesn't run as root needs `notify.allow("<user>")` in the section's apply
  step to join the `thothnas-notify` group.

## 10. The page and the sidebar

Create `templates/example/index.html`, extending `base.html`.
[The page](03-the-page.md) covers the template, the JavaScript helpers, how
addresses work when the page is shown through another system, and the CSS.

### The sidebar

Add a link in the right section of `templates/base.html` (Overview, Storage,
Sharing, Backup, Services, ...). For a section behind a feature:

```html
<a href="{{ url_for('example.index') }}" class="nav-item {% if request.blueprint == 'example' %}active{% endif %}" data-item="example" data-feature="example"{% if not installed('example') %} data-missing data-optin{% endif %}>
  <i class="fa fa-cube nav-icon"></i>
  <span>Example</span>
</a>
```

`installed(id)` comes from `features.py`. With `data-missing data-optin`, the
link is hidden while the feature isn't installed, unless the user turns it on in
the sidebar's edit mode ("Edit sidebar" at its bottom) or on the Features page
(it's a per-user preference). Edit mode lists every `.nav-item[data-item]` by
itself, so a new link needs nothing more. Users can also reorder the links within
a section there (the `sidebar-order` preference); a link added later goes after
the one it follows in the template. A
section without a feature leaves out `data-feature` and the `{% if %}`.

## 11. Help and the user guide

Every page has a help button that opens its section of the user guide
([The user guide and help](07-user-guide.md) has the details):

1. Describe the page in the right chapter of `docs/user-guide/`, in plain
   language for a home NAS owner. Give a page with tabs a `###` heading per tab
   named like the tab, and the help panel opens that part.
2. Add the blueprint to `HELP` in `modules/guide.py`:
   `"example": "07-network#example"`. `tests/test_guide.py` fails for a
   sidebar page without one, or one that points at a heading that isn't there.
3. Add the page to `SHOTS` in `docs/user-guide/tools/shots.py` and take the
   screenshots again (`docs/user-guide/tools/README.md`).

## 12. What else to hook into

Depending on what the section does, it registers with the parts of ThothNAS
that look after the whole system. [Living with the rest of the
system](04-system-integration.md) explains each one:

- writes system files: a configuration restore step, `restore.register_apply`
  ([Configuration backup](06-config-backup.md));
- listens on the network: `svc.register_listener`, and its ports in
  `firewall.services()`;
- uses or mounts folders: `svc.register_paths`, `svc.register_mounts`;
- writes backups to a local folder: `svc.backup_dest_error` when saving and
  `svc.register_backup_dests`;
- makes snapshots: the shared engine in `modules/snapshots.py`;
- tells the owner something: `notify.send` / `notify.alert`.

## 13. Packaging and tests

New files in `modules/`, `templates/`, `static/`, `ansible/` and `bin/` ship by
themselves; a new top-level file or directory needs adding to `build-deb.sh`
([Packaging](09-packaging.md)). Add unit tests in `tests/test_example.py` (what
the section accepts and refuses, the files it writes, its routes; run them with
`tests/run-unit.sh example`), the end-to-end ones to `tests/test_thothnas.py`, and
run `py_compile` at least ([Testing](08-testing.md)).

## 14. Checklist

- [ ] `modules/example.py` with the GPL header, a short docstring, and
      `@login_required` on every route
- [ ] Imported and registered in `app.py` with `url_prefix="/example"`
- [ ] Listed in `SECTIONS` in `modules/roles.py` with grantable `None` (roles reach it
      only once it's checked; `tests/test_roles.py` fails for a blueprint left out)
- [ ] Packages declared with `register(Feature(...))` and `guard_blueprint`, not
      installed up front
- [ ] Tables in `init_db()` with `CREATE TABLE IF NOT EXISTS`; later columns
      added with `_add_column`
- [ ] Simple settings stored with `svc.settings` / `svc.save_settings`
- [ ] Every input checked; argument lists for `subprocess`, no `shell=True`
- [ ] Errors returned as `{"error": "..."}` with a 4xx/5xx status
- [ ] Slow work run as tasks (`start_task` / `task_response`, `runTask` on the page)
- [ ] Schedules checked with `valid_cron`, added to `sync_cron()` and `jobrunner.py`
- [ ] Results and problems sent with `notify.send()` / `notify.alert()`, not `mail`
- [ ] A section that writes system files registers a restore step with
      `restore.register_apply` (see [Configuration backup](06-config-backup.md))
- [ ] A network service registers with `svc.register_listener` and limits itself to
      the `<prefix>listen` interfaces (by name, or `svc.listen_addresses` for
      services that only take addresses), so the Network page can choose where it listens
- [ ] `templates/example/index.html` extends `base.html`, includes `#output-modal`
      if it follows tasks, and puts text in safely
- [ ] User and group fields use `data-account`, new passwords `data-genpass`
- [ ] Sidebar link in `templates/base.html`, with `data-feature` / `data-missing`
      if the section is optional
- [ ] Described in `docs/user-guide/`, in `guide.HELP` and in `SHOTS`
- [ ] New top-level files added to `build-deb.sh`
- [ ] No `omv` names or openmediavault mentions, even in code ported from a plugin
- [ ] `py_compile` passes; unit tests in `tests/test_example.py` pass with
      `tests/run-unit.sh`; end-to-end tests added to `tests/test_thothnas.py` and run
