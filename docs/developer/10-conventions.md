# 10. Conventions

## Safety

ThothNAS runs as root, so everything from the browser is untrusted until
checked.

- Every route has `@login_required`. Only administrators reach it unless it's
  marked `for_users` (`auth.py`); a route for regular users shows them only
  their own things and touches files as them (`modules/asuser.py`).
- Pass argument lists to `subprocess.run`, never `shell=True` with anything
  from the user. Add a `timeout` for anything that talks to the network.
- Check names, hosts and paths with regexes before they reach a command,
  config file or playbook; numbers against ranges; schedules with `valid_cron`.
- Values go to SQLite as `?` parameters. Only column names your own code
  chose are put into SQL text.
- Pass data to playbooks as `extra_vars`, never by building YAML from strings.
- In pages, anything from the user or the system goes in with `textContent`
  or `esc()`, never straight into `innerHTML`.
- Never install packages up front: a section's packages are a `Feature`.
- Backups never go into a folder the write cache keeps in memory
  (`svc.backup_dest_error`, `svc.register_backup_dests`).
- A disk shared over the network is the client's: register it with
  `blockdev.register_exports`, and leave out what `blockdev.exported()` lists
  wherever disks are picked, formatted or mounted.

## Code

- Follow the module next to yours. `modules/iperf3.py` is small and shows the
  whole pattern.
- Docstrings and comments are short and say *why*. Match the style of the
  surrounding code: names, density of comments, idioms.
- No frameworks and no JavaScript build tooling. The front end is plain JS
  in `static/js/main.js` and in each page.
- Errors are `{"error": "..."}` with a 4xx/5xx status, written as a short
  sentence the owner understands.
- Write config files from Python, from the database. Shared system files
  (`/etc/fstab`, exports) are changed only in the lines ThothNAS marked.
- Name what lands on the system with `thothnas` or `tn-`: logs
  `/var/log/thothnas-<name>.log`, scripts `bin/tn-<name>`, metapackages
  `thothnas-feature-<id>`.

## Text

Write UI text, errors and the user guide in plain language for a home NAS
owner. Say what something does for them ("Other machines can then measure
their speed to this one"), not how it's built. No jargon where a plain word
works; when a technical word is the one they'll meet elsewhere (RAID,
snapshot), the user guide's glossary explains it.

## License and headers

ThothNAS is GPL-3.0-only, copyright Aaron Murray. New files start with:

```python
# Copyright (c) 2026 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
```

Code from others keeps its own license (as `vendor/nvmet`, Apache-2.0) and
needs a license check before it comes in.

## No OMV references

Many sections began as ports of another NAS project's plugins, but ThothNAS
is its own product. Don't use that project's name or its `omv` prefix in
names, paths, logs or UI text, not even in "ported from" notes. When porting, rename
everything to ThothNAS or `tn-` equivalents. Two exceptions refer to OMV the
product: the OpenMediaVault 8 VM installer (`bin/tn-install-omv8`) and the
compose examples URL.

## Commits

Say what was tested and how, and say plainly when something couldn't be tried
on a real system ([Testing](08-testing.md)).
