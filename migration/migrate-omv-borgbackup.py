#!/usr/bin/env python3
#
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
#
"""One-off move of openmediavault-borgbackup's setup to ThothNAS (not part of ThothNAS).

Reads OMV's config.xml and adds to ThothNAS's database:

1. Repositories, with their passphrases, quotas and environment variables, and
   their compact schedules. Each is opened with borg once (borg info) to check
   the passphrase, read its encryption mode and accept the new way its location
   is written. A repository ThothNAS already has (same location) is reused.
2. Backup jobs, with the same names, so pruning keeps working on the archives
   OMV made. OMV can run one job on several schedules (hourly, daily...);
   they're kept as one ThothNAS schedule with several cron expressions (";").
   A ThothNAS from before that was possible gets the most frequent one only.
3. Serve clients (borg serve over SSH). ThothNAS writes their keys, then OMV's
   block is removed from each user's authorized_keys.

The archives themselves, root's borg keys (~/.config/borg/keys) and caches stay
where they are: ThothNAS also runs borg as root. Logs stay in /var/log/borgbackup.

Run it as root with --dry-run first. Every file it changes is copied to
/root/omv-borg-migration-<time>/ first.
"""

import argparse
import json
import os
import pwd
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

OMV_KEYS_START = "# >>> openmediavault-borgbackup serve >>>"
OMV_KEYS_END = "# <<< openmediavault-borgbackup serve <<<"
OMV_CRON = "/etc/cron.d/openmediavault-borgbackup"

args = None
backup_dir = None
notes = []
multi_cron = False   # the installed ThothNAS takes several cron expressions separated by ;


def say(msg=""):
    print(msg, flush=True)


def change(msg):
    """Report a change; True if it should be made (not a dry run)."""
    say("  " + ("[dry run] would " if args.dry_run else "") + msg)
    return not args.dry_run


def note(msg):
    say("  NOTE: " + msg)
    notes.append(msg)


def keep_copy(path):
    if args.dry_run or not os.path.exists(path):
        return
    dest = os.path.join(backup_dir, path.lstrip("/").replace("/", "__"))
    if not os.path.exists(dest):
        shutil.copy2(path, dest)


def truthy(v):
    return (v or "").strip().lower() in ("1", "true", "yes", "y", "on")


def num(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def lines(text):
    """OMV keeps lists comma-separated; ThothNAS one per line."""
    return "\n".join(p.strip() for p in (text or "").split(",") if p.strip())


def thothnas(code, *extra):
    """Run code inside ThothNAS (its modules on the path)."""
    return subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); " + code,
                           args.thothnas_dir, *extra], cwd=args.thothnas_dir, capture_output=True, text=True)


# --- reading OMV's config -------------------------------------------------------

def rows(root, xpath):
    return [{c.tag: (c.text or "") for c in el} for el in root.findall(xpath)]


def sharedfolder_paths(root):
    """uuid -> absolute path of OMV's shared folders."""
    mounts = {m.get("uuid"): m.get("dir", "") for m in rows(root, ".//system/fstab/mntent")}
    out = {}
    for sf in rows(root, ".//system/shares/sharedfolder"):
        base = mounts.get(sf.get("mntentref"))
        if base:
            out[sf["uuid"]] = os.path.normpath(os.path.join(base, sf.get("reldirpath", "").strip("/")))
    return out


def split_uri(uri):
    """OMV's remote URI -> (user, host, path, port) in ThothNAS's terms."""
    uri = uri.strip()
    m = re.match(r"^ssh://(?:([^@/]+)@)?(\[[^\]]+\]|[^:/]+)(?::(\d+))?(/.*)$", uri)
    if m:
        user, host, port, path = m.groups()
        # borg: ssh://host/./rel and ssh://host/~/x are relative; ssh://host/abs is absolute
        if path.startswith("/./"):
            path = path[3:]
        elif path.startswith("/~"):
            path = path[1:]
        return user or "", host, path, port
    m = re.match(r"^(?:([^@:/]+)@)?([^:/]+):(.+)$", uri)
    if m:
        return m.group(1) or "", m.group(2), m.group(3), None
    return None


def schedule(item, kinds):
    """[(kind, cron)] of an OMV job's enabled schedules, most frequent first.
    kinds: [(kind, cron fields function)] from most to least frequent."""
    return [(kind, fields(item)) for kind, fields in kinds
            if truthy(item.get(f"{kind}enable")) and fields(item) is not None]


def joined(scheds):
    """ThothNAS's schedule field, and the kinds left out (on an older ThothNAS)."""
    crons = list(dict.fromkeys(c for _, c in scheds))
    if multi_cron or len(crons) <= 1:
        return "; ".join(crons), []
    return scheds[0][1], [k for k, _ in scheds[1:]]


def archive_cron(a):
    m = lambda k: num(a.get(f"{k}min"))
    h = lambda k: num(a.get(f"{k}hour"))
    on = lambda k: num(a.get(k)) > 0
    return schedule(a, [
        ("hourly", lambda a: f"{m('hourly')} * * * *" if on("hourly") else None),
        ("daily", lambda a: f"{m('daily')} {h('daily')} * * *" if on("daily") else None),
        ("weekly", lambda a: f"{m('weekly')} {h('weekly')} * * 1" if on("weekly") else None),
        ("monthly", lambda a: f"{m('monthly')} {h('monthly')} 1 * *" if on("monthly") else None),
        ("yearly", lambda a: f"{m('yearly')} {h('yearly')} 1 1 *" if on("yearly") else None),
    ])


def compact_cron(c):
    return schedule(c, [
        ("daily", lambda c: f"{num(c.get('dailymin'))} {num(c.get('dailyhour'))} * * *"),
        ("weekly", lambda c: f"{num(c.get('weeklymin'))} {num(c.get('weeklyhour'))} * * {num(c.get('weeklyday'), 1)}"),
        ("monthly", lambda c: f"{num(c.get('monthlymin'))} {num(c.get('monthlyhour'))} {num(c.get('monthlyday'), 1)} * *"),
    ])


# --- borg ---------------------------------------------------------------------

def location(repo):
    if not repo["remote_host"]:
        return repo["path"]
    user = repo["remote_user"]
    return f"{user + '@' if user else ''}{repo['remote_host']}:{repo['path']}"


def probe(repo, env_vars):
    """borg info on the repository: (encryption mode or None, message)."""
    if not shutil.which("borg"):
        return None, "borg isn't installed"
    env = {**os.environ, "LC_ALL": "C.UTF-8", **env_vars,
           "BORG_REPO": location(repo), "BORG_PASSPHRASE": repo["passphrase"] or "",
           "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "yes",
           # accepting the location as ThothNAS writes it is the point; a dry run only looks
           "BORG_RELOCATED_REPO_ACCESS_IS_OK": "no" if args.dry_run else "yes",
           # never wait for a password or a host key question
           "BORG_RSH": (repo["rsh"] or env_vars.get("BORG_RSH") or "ssh") + " -o BatchMode=yes"}
    try:
        r = subprocess.run(["borg", "info", "--json"], env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=args.borg_timeout)
    except subprocess.TimeoutExpired:
        return None, f"borg info took over {args.borg_timeout}s"
    if r.returncode == 0:
        try:
            return json.loads(r.stdout)["encryption"]["mode"], "opened"
        except (ValueError, KeyError):
            return None, "opened, but borg's answer couldn't be read"
    err = (r.stderr or "").strip().splitlines()
    msg = err[-1] if err else f"borg info failed ({r.returncode})"
    if args.dry_run and "relocat" in (r.stderr or "").lower():
        msg = "its location is written differently now; the real run accepts that"
    return None, msg


# --- 1. repositories ----------------------------------------------------------

def import_repos(root, conn, sf):
    say("== Repositories")
    envs = {}
    for e in rows(root, ".//services/borgbackup/envvars/envvar"):
        envs.setdefault(e.get("reporef", ""), {})[e.get("envname", "")] = e.get("envvalue", "")
    for ref in envs:
        if ref not in {r.get("uuid") for r in rows(root, ".//services/borgbackup/repos/repo")}:
            note(f"environment variables {', '.join(envs[ref])} weren't for a repository "
                 "(OMV used them when creating new ones); not copied")
    compacts = {}
    for c in rows(root, ".//services/borgbackup/compacts/compactsched"):
        if truthy(c.get("enable")):
            compacts.setdefault(c.get("reporef"), []).append(c)

    have = {location(dict(r)): r["id"] for r in conn.execute("SELECT * FROM borg_repos")}
    names = {r[0] for r in conn.execute("SELECT name FROM borg_repos")}
    ids = {}
    for r in rows(root, ".//services/borgbackup/repos/repo"):
        name, kind = r.get("name", "").strip(), r.get("type", "local")
        repo = {"name": name, "remote_user": "", "remote_host": "", "rsh": "",
                "passphrase": r.get("passphrase") or "", "quota": r.get("storquota", "").strip()}
        env_vars = {k: v for k, v in envs.get(r.get("uuid"), {}).items() if k}
        if kind == "remote":
            parts = split_uri(r.get("uri", ""))
            if not parts:
                note(f"repository {name}: couldn't read its address {r.get('uri')!r}; skipped")
                continue
            repo["remote_user"], repo["remote_host"], repo["path"], port = parts
            if port and port != "22":
                rsh = env_vars.get("BORG_RSH") or "ssh"
                repo["rsh"] = f"{rsh} -p {port}"
                note(f"repository {name}: port {port} goes in its SSH command ({repo['rsh']})")
        else:
            repo["path"] = sf.get(r.get("sharedfolderref"))
            if not repo["path"]:
                note(f"repository {name}: its shared folder isn't in OMV's config; skipped")
                continue
        loc = location(repo)
        if loc in have:
            say(f"  {name} ({loc}): already in ThothNAS")
            ids[r["uuid"]] = have[loc]
            continue
        if name in names:
            note(f"repository {name}: ThothNAS already has a repository of that name elsewhere; skipped")
            continue

        mode, msg = probe(repo, env_vars)
        if mode:
            repo["encryption"] = mode
        else:
            repo["encryption"] = "keyfile" if truthy(r.get("encryption")) else "none"
            note(f"repository {name}: {msg}; taking its encryption as {repo['encryption']}")
        cs = compacts.get(r.get("uuid"), [])
        sched, dropped = joined([kc for c in cs for kc in compact_cron(c)])
        if len({num(c.get("cthreshold"), 10) for c in cs}) > 1:
            note(f"repository {name}: its compact schedules had different thresholds; the first one's is used")
        if dropped:
            note(f"repository {name}: compacts {sched!r} only, not also {', '.join(dropped)}")
        v = {
            "name": name, "path": repo["path"], "remote_user": repo["remote_user"],
            "remote_host": repo["remote_host"], "encryption": repo["encryption"],
            "passphrase": repo["passphrase"], "quota": repo["quota"], "rsh": repo["rsh"],
            "initialized": 1, "compact_cron": sched,
            "compact_threshold": num(cs[0].get("cthreshold"), 10) if cs else 10,
            "compact_email": ("always" if truthy(cs[0].get("email")) else "") if cs else "",
        }
        desc = (f"add repository {name}: {loc}, {v['encryption']}"
                f"{', borg info: ' + msg if mode else ''}"
                f"{', compact ' + repr(sched) if sched else ''}"
                f"{', variables ' + ', '.join(env_vars) if env_vars else ''}")
        if change(desc):
            cur = conn.execute(f"INSERT INTO borg_repos ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                               tuple(v.values()))
            ids[r["uuid"]] = cur.lastrowid
            conn.executemany("INSERT INTO borg_env_vars (repo_id, name, value) VALUES (?, ?, ?)",
                             [(cur.lastrowid, k, val) for k, val in env_vars.items()])
        else:
            ids[r["uuid"]] = f"<new {name}>"
        have[loc] = ids[r["uuid"]]
        names.add(name)
    return ids


# --- 2. jobs ------------------------------------------------------------------

def import_jobs(root, conn, repo_ids):
    say("== Backup jobs")
    have = {(r[0], r[1]) for r in conn.execute("SELECT name, repo_id FROM borg_archives")}
    for a in rows(root, ".//services/borgbackup/archives/archive"):
        name = a.get("name", "").strip()
        repo_id = repo_ids.get(a.get("reporef"))
        if repo_id is None:
            note(f"job {name}: its repository wasn't copied; skipped")
            continue
        if (name, repo_id) in have:
            say(f"  {name}: already in ThothNAS")
            continue
        cron, dropped = joined(archive_cron(a))
        kind = a.get("compressiontype") or "none"
        v = {
            "name": name, "repo_id": repo_id,
            "paths": lines(a.get("include")), "exclude": lines(a.get("exclude")),
            "compression": kind if kind in ("lz4", "zstd", "zlib", "lzma", "none") else "lz4",
            "compression_level": 0 if kind in ("none", "lz4") else num(a.get("compressionratio"), 0),
            "onefs": int(truthy(a.get("onefs"))), "basedir": (a.get("basedir") or "").strip(),
            "ratelimit": num(a.get("ratelimit")), "list_files": int(truthy(a.get("list"))),
            "compact": int(truthy(a.get("compact"))), "compact_threshold": num(a.get("cthreshold"), 10),
            "enabled": int(truthy(a.get("enable"))), "cron": cron,
            "email": "always" if truthy(a.get("email")) else "",
            "pre_script": a.get("prescript") or "", "post_script": a.get("postscript") or "",
        }
        for k in ("hourly", "daily", "weekly", "monthly", "yearly"):
            v[f"prune_{k}"] = num(a.get(k))
        keep = ", ".join(f"{k} {v['prune_' + k]}" for k in ("hourly", "daily", "weekly", "monthly", "yearly")
                         if v["prune_" + k])
        desc = (f"add job {name}: {v['paths'].replace(chr(10), ', ') or '(no folders)'}, "
                f"{repr(cron) if cron else 'no schedule'}{'' if v['enabled'] else ' (disabled)'}"
                f", keep {keep or 'all'}")
        if change(desc) and not isinstance(repo_id, str):
            conn.execute(f"INSERT INTO borg_archives ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                         tuple(v.values()))
        if dropped:
            note(f"job {name}: runs {cron!r} only, not also on its {', '.join(dropped)} schedule")
        if not v["paths"]:
            note(f"job {name}: has no folders to back up; add them before it runs")
        if (v["pre_script"] + v["post_script"]).strip():
            note(f"job {name}: its pre/post-script now runs with /bin/sh (OMV used bash), and a "
                 "failing pre-script now skips the backup; check it")


# --- 3. serve clients ---------------------------------------------------------

def import_serves(root, conn, sf):
    say("== Serve clients")
    names = {r[0] for r in conn.execute("SELECT name FROM borg_serves")}
    keys = {r[0] for r in conn.execute("SELECT publickey FROM borg_serves")}
    users, added = set(), 0
    for s in rows(root, ".//services/borgbackup/serves/serve"):
        name, user = s.get("name", "").strip(), s.get("username", "").strip()
        key = " ".join((s.get("publickey") or "").split())
        users.add(user)
        if key in keys:
            say(f"  {name}: already in ThothNAS")
            continue
        if name in names:
            note(f"serve client {name}: ThothNAS already has a client of that name; skipped")
            continue
        path = sf.get(s.get("sharedfolderref", ""))
        if not path:
            note(f"serve client {name}: had no folder (OMV let it reach any path); ThothNAS needs one, "
                 "so it was skipped. Add it on the BorgBackup page")
            users.discard(user)
            continue
        v = {"name": name, "username": user, "path": path.rstrip("/"), "publickey": key,
             "privatekey": s.get("privatekey") or "", "appendonly": int(truthy(s.get("appendonly"))),
             "quota": (s.get("storquota") or "").strip()}
        if change(f"add serve client {name}: {user} -> {v['path']}{' (append only)' if v['appendonly'] else ''}"):
            conn.execute(f"INSERT INTO borg_serves ({', '.join(v)}) VALUES ({', '.join('?' * len(v))})",
                         tuple(v.values()))
            added += 1
        names.add(name)
        keys.add(key)
    return users, added


def swap_keys(users):
    """ThothNAS writes its block of keys, then OMV's goes."""
    r = thothnas("from modules.borgbackup import serve_apply; "
                 "out = []; rc = serve_apply(out.append); print(''.join(out), end=''); sys.exit(rc)")
    if r.returncode != 0:
        say(f"  ThothNAS couldn't write the keys, so OMV's are left in place:\n{r.stdout}{r.stderr}")
        return
    say("  ThothNAS's keys written")
    for pw in pwd.getpwall():
        f = os.path.join(pw.pw_dir, ".ssh", "authorized_keys")
        if not pw.pw_dir.startswith("/") or os.path.islink(f) or not os.path.isfile(f):
            continue
        with open(f) as fh:
            text = fh.read()
        new = re.sub(rf"(?ms)^{re.escape(OMV_KEYS_START)}\n.*?^{re.escape(OMV_KEYS_END)}\n?", "", text)
        if new != text and change(f"remove OMV's borg serve keys from {f}"):
            keep_copy(f)
            with open(f, "w") as fh:
                fh.write(new)


# --- main ---------------------------------------------------------------------

def main():
    global args, backup_dir, multi_cron
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    ap.add_argument("--disable-omv-cron", action="store_true",
                    help=f"move {OMV_CRON} away so OMV's jobs stop running")
    ap.add_argument("--skip-serves", action="store_true", help="leave the serve clients alone")
    ap.add_argument("--borg-timeout", type=int, default=600, help="seconds borg info may take per repository")
    ap.add_argument("--omv-config", default="/etc/openmediavault/config.xml")
    ap.add_argument("--thothnas-dir", default="/opt/thothnas")
    ap.add_argument("--db", default="/etc/thothnas.db")
    ap.add_argument("--backup-dir", default=f"/root/omv-borg-migration-{time.strftime('%Y%m%d-%H%M%S')}",
                    help="where copies of changed files go")
    args = ap.parse_args()
    backup_dir = args.backup_dir
    if os.geteuid() != 0:
        say("Note: not running as root.")
    if not os.path.exists(args.omv_config):
        sys.exit(f"No OMV config at {args.omv_config}")
    if not args.dry_run:
        os.makedirs(backup_dir, exist_ok=True)
        say(f"Copies of changed files go to {backup_dir}")
        keep_copy(args.db)

    try:
        with open(os.path.join(args.thothnas_dir, "modules", "borgbackup.py")) as f:
            multi_cron = "def _schedules(" in f.read()
    except OSError:
        pass
    if not multi_cron:
        say("This ThothNAS runs each job on one schedule; update it first to keep all of OMV's.")

    root = ET.parse(args.omv_config).getroot()
    if root.find(".//services/borgbackup") is None:
        sys.exit("OMV's config has no borgbackup section")
    sf = sharedfolder_paths(root)
    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    try:
        repo_ids = import_repos(root, conn, sf)
        import_jobs(root, conn, repo_ids)
        users, added = (set(), 0) if args.skip_serves else import_serves(root, conn, sf)
        conn.commit()
    finally:
        conn.close()

    if not args.dry_run:
        r = thothnas("from scheduler import sync_cron; sys.exit(0 if sync_cron() else 1)")
        say("  ThothNAS's cron file rewritten" if r.returncode == 0
            else "  couldn't rewrite ThothNAS's cron file: save any job on the BorgBackup page to do it")
    if not args.skip_serves:
        if args.dry_run:
            say("  [dry run] would write ThothNAS's serve keys and remove OMV's block from authorized_keys")
        elif users:
            swap_keys(users)

    if os.path.exists(OMV_CRON):
        with open(OMV_CRON) as f:
            active = [l for l in f if "/borg" in l and not l.lstrip().startswith("#")]
        if active:
            if args.disable_omv_cron:
                if change(f"move {OMV_CRON} into {backup_dir} (OMV's jobs would run as well)"):
                    shutil.move(OMV_CRON, os.path.join(backup_dir, "cron.d__openmediavault-borgbackup"))
            else:
                note(f"{OMV_CRON} still runs {len(active)} job(s). Rerun with --disable-omv-cron, "
                     "or every backup runs twice")

    if notes:
        say("\n== To check")
        for n in notes:
            say("  - " + n)
    say("Dry run: nothing changed." if args.dry_run else "Done.")


if __name__ == "__main__":
    main()
