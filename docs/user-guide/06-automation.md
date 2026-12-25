# 6. Scripts and schedules

Most jobs a NAS needs, such as backups, scrubs and scans, have their own
schedules on their own pages. *Automation › Scripts* is for anything else: your
own small programs, run by hand or on a schedule.

> **Careful:** Scripts and commands here run as **root**, the all-powerful
> administrator account, unless a scheduled job is set to run as another user. A wrong command can delete data or stop the NAS from
> starting. Only run things you understand, from sources you trust.

![Scripts](images/scripts.png)

## Run a command

The **Run a command** box runs one command straight away and shows its output,
like a quick terminal. The output shows as it comes, and **Stop** ends the
command. If you close the window it keeps running: the **Recent tasks** button
in the top bar opens it again. For anything that asks questions as it runs, use
the [Terminal](08-system.md#terminal).

### Command History

Every command run from the box, and every script run with **Run**, is kept on the
**Command History** tab (the **History** button on the box opens it): when it
started, who ran it, what ran and its exit code, where 0 means it worked. **Output**
shows what it printed, or follows it live while it still runs. **Use again**
puts a command back in the box, and **Run again** runs a script with the same
arguments. **Delete** removes an entry. The last 200 are kept.

## Scripts

A script is a saved list of commands. Click **New Script**, give it a **name**,
choose the **type** (a shell script, `.sh`, or Python, `.py`), add a
description, and write the commands. The example NAS has a `disk-space-report`
script:

```sh
#!/bin/sh
# Report how full each disk is
df -h /srv/data /tank /srv/backup
```

On each script, **Run** runs it now and shows the output as it comes (like
**Run a command**, it has no time limit and **Stop** ends it), **Edit** changes
it. **⋯** has **Changes to this script** (on *System › Config changes*,
with what was removed and added each time; it's there while Config changes is
recording) and **Delete**.

**Import** brings in scripts you already have: choose files from your
computer, or a script or a folder of them on the NAS (only the scripts
directly in the folder, not those in its subfolders). Each one becomes a
script named after its file. Files ending in `.sh`, `.py` or `.pl` count, and
so do files without one of those endings that start with a `#!` line for
bash, sh, Python or Perl. A file whose name is already used by a script is
left out; the list after the import says which files came in and why any
didn't.

## Scheduled jobs

A job runs a saved script, or a single command, on a schedule.

![Scheduled jobs](images/scripts-scheduled-jobs.png)

Click **Add Job** and choose:

- what it **runs**: a saved **script** and any **arguments** to give it, or a
  **command**, such as `find /srv/data/tmp -mtime +30 -delete`. A command is run
  by bash, so pipes (`|`), `&&` and redirects (`>`) work;
- **Run as**: the user account it runs as. Leave it empty to run as root, or
  pick a less powerful user when the job only needs that user's files;
- the **schedule**, in cron notation: minute, hour, day of month, month, day of
  week. `0 8 * * 1` is 8:00 every Monday; `*/15 * * * *` is every 15 minutes;
- **Run later if missed**: if the NAS was off or asleep at that time, the job
  runs once, a few minutes after it's on again;
- **Log retention**: how many days to keep each run's output;
- **Notify**: when to send a [notification](08-system.md#notifications), such as
  when it fails.

**Run now** on a job runs it now and shows the output as it comes; **Stop** ends it.
A job run on its schedule is stopped after 6 hours.

**Run History** keeps the output of every run, so you can see what happened
overnight.

![Script run history](images/scripts-run-history.png)

## Anacron

A cron schedule only runs if the NAS is on at that moment, unless the job has
**Run later if missed** ticked. **Anacron** (its own feature) runs a task **once every so many days**, and catches up after the
machine was switched off. Use it for jobs on a NAS that isn't on all the time,
such as a weekly clean-up.

## The API

Every ThothNAS page gets its information from the NAS, and makes its changes,
through addresses ending in `/api/...`. Scripts and other programs can use the
same addresses, for example to start a backup from a script, or to show the
NAS's state in Home Assistant.

### Signing in with a token

A program signs in with an **API token**, not your password. Make one in
*Settings › Account › API tokens* (see [API tokens](01-getting-started.md#api-tokens)).
Choose **Look only** for anything that only reads, such as a dashboard. An
administrator's look-only token reads the dashboard's figures and what a role
could be allowed to see, nothing more. The
program sends the token in each request's `Authorization` header:

```
curl -H "Authorization: Bearer tn_…" https://nas.local:5000/api/system/stats
```

A token can do what its owner can do. Someone with a [role](08-system.md#roles)
gets exactly what the role gives them, through a token too. Use HTTPS when a
token travels over a network you don't trust, and keep it as safe as a password.

### Finding the addresses

The easiest way to find an address is to watch a page use it. Open the page,
press F12 for the browser's developer tools, choose the **Network** tab, and
type `api` in its filter box. Click the button you want a script to press, and
the list shows the request: its method (`GET` to read, `POST`, `PUT` or
`DELETE` to change), its address, and under *Payload* what it sent.

For example, *Run* on a BorgBackup job sends `POST /borgbackup/api/archives/3/run`,
where 3 is the job's number.

The addresses are the ones ThothNAS's own pages use, not a fixed public API.
They can change between versions, so check your scripts after an update.

### What comes back

Requests and replies are JSON. A request that went wrong gets an HTTP error
status and a message:

```
{"error": "enter the full name, such as mynas.duckdns.org"}
```

| Status | Means |
|---|---|
| 401 | The token is wrong, has expired or was deleted |
| 403 | The token's owner may not do this (a look-only token, or not their role) |
| 409 | The feature this needs isn't installed |

Anything that takes more than a moment, such as a backup or an update, runs
as a **task**. The reply only gives its number, `{"ok": true, "task": "a1b2c3"}`.
Ask `GET /tasks/api/a1b2c3` for its progress. The reply holds the `output` so far,
`done` (true once it has finished) and `rc` (0 when it worked). Pass the
`offset` from the last reply, as `?offset=...`, to get only the new output.
For example, in a shell script:

```
NAS=https://nas.local:5000
AUTH="Authorization: Bearer $THOTHNAS_TOKEN"
task=$(curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" -d '{}' \
       "$NAS/borgbackup/api/archives/3/run" | jq -r .task)
until curl -s -H "$AUTH" "$NAS/tasks/api/$task" | jq -e .done >/dev/null; do sleep 10; done
curl -s -H "$AUTH" "$NAS/tasks/api/$task" | jq '{rc, output}'
```

### Home Assistant

Home Assistant's REST sensor can read the NAS with a look-only token. In
`configuration.yaml`:

```
sensor:
  - platform: rest
    name: NAS disk used
    resource: https://nas.local:5000/api/system/stats
    headers:
      Authorization: !secret thothnas_token
    value_template: "{{ value_json.disk_percent }}"
    unit_of_measurement: "%"
    json_attributes: [cpu_percent, mem_percent, load_1, uptime_seconds]
```

with `thothnas_token: Bearer tn_…` in `secrets.yaml`.
