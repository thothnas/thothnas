#!/usr/bin/env python3
"""SQLite database layer and visual editor"""

import os
import re
import sqlite3
import logging
import json
from contextlib import contextmanager
from flask import Blueprint, render_template, request, jsonify, session

from auth import login_required
from config import load_config
from i18n import gettext as _

logger = logging.getLogger(__name__)
db_bp = Blueprint("db", __name__)

_db_file = None


def get_db_file() -> str:
    global _db_file
    if _db_file is None:
        _db_file = load_config().db_file
    return _db_file


_wal_set = set()


@contextmanager
def get_db():
    path = get_db_file()
    if not os.path.exists(path):
        # Made root-only before sqlite creates it with the umask's mode (0644):
        # init_db's chmod would leave a moment in which others could open it
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        except FileExistsError:
            pass
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # WAL is kept in the database file once set, so once per process is enough
    if path not in _wal_set:
        conn.execute("PRAGMA journal_mode = WAL")
        _wal_set.add(path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _idents(*names):
    # Table and column names go into the SQL text, so only plain names
    for n in names:
        if not _IDENT.match(n):
            raise ValueError(f"not a column or table name: {n!r}")


def insert_row(conn, table, values: dict) -> int:
    """INSERT values ({column: value}) into table; the new row's id."""
    _idents(table, *values)
    return conn.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                        list(values.values())).lastrowid


def update_row(conn, table, row_id, values: dict) -> int:
    """UPDATE the row with id row_id to values; how many rows changed."""
    _idents(table, *values)
    return conn.execute(f"UPDATE {table} SET {', '.join(k + ' = ?' for k in values)} WHERE id = ?",
                        [*values.values(), row_id]).rowcount


def get_row(table, row_id) -> dict | None:
    """The row with id row_id as a dict, or None."""
    _idents(table)
    with get_db() as conn:
        row = conn.execute(f"SELECT * FROM {table} WHERE id = ?", (row_id,)).fetchone()
    return dict(row) if row else None


def save_row(table, row_id, values: dict) -> int | None:
    """Update row row_id, or insert a new row when row_id is None. The row's
    id, or None when the row to update is gone."""
    with get_db() as conn:
        if row_id is None:
            return insert_row(conn, table, values)
        return row_id if update_row(conn, table, row_id, values) else None


def init_db():
    with get_db() as conn:
        conn.executescript("""
        -- BorgBackup
        CREATE TABLE IF NOT EXISTS borg_repos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            path TEXT NOT NULL,
            remote_user TEXT,
            remote_host TEXT,
            encryption TEXT DEFAULT 'none',
            passphrase TEXT,
            quota TEXT,
            rsh TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS borg_archives (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            repo_id INTEGER NOT NULL REFERENCES borg_repos(id) ON DELETE CASCADE,
            paths TEXT NOT NULL,
            exclude TEXT,
            compression TEXT DEFAULT 'lz4',
            prune_hourly INTEGER DEFAULT 0,
            prune_daily INTEGER DEFAULT 7,
            prune_weekly INTEGER DEFAULT 4,
            prune_monthly INTEGER DEFAULT 6,
            prune_yearly INTEGER DEFAULT 1,
            enabled INTEGER DEFAULT 1,
            cron TEXT,
            email TEXT,
            pre_script TEXT,
            post_script TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS borg_env_vars (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_id INTEGER NOT NULL REFERENCES borg_repos(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            value TEXT
        );
        -- Clients that back up to this NAS with borg serve (keys in the user's authorized_keys)
        CREATE TABLE IF NOT EXISTS borg_serves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            username TEXT NOT NULL,
            path TEXT NOT NULL,
            publickey TEXT NOT NULL,
            privatekey TEXT,
            appendonly INTEGER DEFAULT 1,
            quota TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- KVM
        CREATE TABLE IF NOT EXISTS kvm_backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            vm_name TEXT NOT NULL,
            backup_path TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            cron TEXT,
            keep_count INTEGER DEFAULT 3,
            compress INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- Docker Compose
        CREATE TABLE IF NOT EXISTS compose_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            path TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            description TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS compose_env_vars (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER REFERENCES compose_files(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            value TEXT,
            scope TEXT DEFAULT 'global'
        );
        CREATE TABLE IF NOT EXISTS compose_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            file_id INTEGER REFERENCES compose_files(id) ON DELETE CASCADE,
            action TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            cron TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS compose_dockerfiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT,
            body TEXT,
            script_name TEXT,
            script TEXT,
            conf_name TEXT,
            conf TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- MergerFS
        CREATE TABLE IF NOT EXISTS mergerfs_pools (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            paths TEXT NOT NULL,
            mountpoint TEXT NOT NULL,
            policy TEXT DEFAULT 'mfs',
            options TEXT,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- SnapRAID: aio holds the AIO script settings as JSON, cron/enabled
        -- its schedule, extra is appended to the generated snapraid config
        CREATE TABLE IF NOT EXISTS snapraid_arrays (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            extra TEXT,
            aio TEXT,
            cron TEXT,
            enabled INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS snapraid_drives (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            array_id INTEGER NOT NULL REFERENCES snapraid_arrays(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            path TEXT NOT NULL UNIQUE,
            content INTEGER DEFAULT 0,
            data INTEGER DEFAULT 0,
            parity INTEGER DEFAULT 0,
            paritynum INTEGER DEFAULT 1,
            paritysplit INTEGER DEFAULT 0,
            emptydir INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (array_id, name)
        );

        CREATE TABLE IF NOT EXISTS snapraid_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            array_id INTEGER NOT NULL REFERENCES snapraid_arrays(id) ON DELETE CASCADE,
            rule TEXT NOT NULL,
            include INTEGER DEFAULT 0
        );

        -- Remote mounts: mounted at /srv/remotemount/<name> by a systemd
        -- unit; password is rclone-obscured for rclone sftp/ftp/webdav
        CREATE TABLE IF NOT EXISTS remote_mounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL,
            rclone_type TEXT,
            server TEXT,
            share TEXT,
            nfs4 INTEGER DEFAULT 0,
            username TEXT,
            password TEXT,
            options TEXT,
            automount INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- restic: env is JSON {name: value} for the repository's commands
        CREATE TABLE IF NOT EXISTS restic_repos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL,
            location TEXT NOT NULL,
            passphrase TEXT NOT NULL,
            access_key TEXT,
            secret_key TEXT,
            connections INTEGER DEFAULT 0,
            options TEXT,
            env TEXT,
            check_enabled INTEGER DEFAULT 0,
            check_cron TEXT,
            check_read_data TEXT,
            check_email TEXT DEFAULT 'onerror',
            forget_enabled INTEGER DEFAULT 0,
            forget_cron TEXT,
            keep_last INTEGER DEFAULT 0,
            keep_daily INTEGER DEFAULT 7,
            keep_weekly INTEGER DEFAULT 4,
            keep_monthly INTEGER DEFAULT 12,
            keep_yearly INTEGER DEFAULT 0,
            forget_host TEXT,
            forget_tag TEXT,
            forget_prune INTEGER DEFAULT 1,
            forget_email TEXT DEFAULT 'onerror',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- kind 'backup' or 'restoretest'; restore_* only for restore tests
        CREATE TABLE IF NOT EXISTS restic_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_id INTEGER NOT NULL REFERENCES restic_repos(id),
            kind TEXT NOT NULL DEFAULT 'backup',
            name TEXT NOT NULL,
            paths TEXT,
            tags TEXT,
            exclude TEXT,
            keep_last INTEGER DEFAULT 0,
            keep_daily INTEGER DEFAULT 0,
            keep_weekly INTEGER DEFAULT 0,
            keep_monthly INTEGER DEFAULT 0,
            keep_yearly INTEGER DEFAULT 0,
            cron TEXT,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'never',
            prescript TEXT,
            postscript TEXT,
            restore_mode TEXT DEFAULT 'dryrun',
            restore_target TEXT,
            restore_include TEXT,
            restore_cleanup INTEGER DEFAULT 1,
            last_snapshot TEXT,
            last_run DATETIME,
            last_rc INTEGER,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS restic_rest_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            hash TEXT NOT NULL
        );

        -- rsnapshot: snapshots of source under dest/<disk label>/<folder>
        CREATE TABLE IF NOT EXISTS rsnapshot_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            source TEXT NOT NULL,
            dest TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            onefs INTEGER DEFAULT 0,
            hourly INTEGER DEFAULT 0,
            daily INTEGER DEFAULT 7,
            weekly INTEGER DEFAULT 4,
            monthly INTEGER DEFAULT 3,
            yearly INTEGER DEFAULT 0,
            numtries INTEGER DEFAULT 1,
            grp TEXT,
            quiet INTEGER DEFAULT 1,
            rsync_args TEXT,
            preexec TEXT,
            postexec TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- Symlinks managed from the Files page
        CREATE TABLE IF NOT EXISTS symlinks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            dest TEXT NOT NULL UNIQUE,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- Sensors: script prints one number, divided by divisor
        CREATE TABLE IF NOT EXISTS tempmon_sensors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            script TEXT NOT NULL,
            divisor REAL DEFAULT 1000,
            unit TEXT DEFAULT 'C',
            grp TEXT,
            widget INTEGER DEFAULT 1,
            chart INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS tempmon_readings (
            sensor_id INTEGER NOT NULL REFERENCES tempmon_sensors(id) ON DELETE CASCADE,
            ts INTEGER NOT NULL,
            value REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS tempmon_readings_ts ON tempmon_readings (sensor_id, ts);

        -- MiniDLNA folders; mtype A/V/P limits a folder to audio/video/pictures
        CREATE TABLE IF NOT EXISTS minidlna_shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE,
            mtype TEXT DEFAULT ''
        );

        -- SFTP: path is bind-mounted at /sftp/<username>/<name>
        CREATE TABLE IF NOT EXISTS sftp_shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            path TEXT NOT NULL,
            name TEXT NOT NULL,
            readonly INTEGER DEFAULT 0,
            UNIQUE (username, name)
        );

        -- iSCSI (tgt): backing is comma separated image files or block devices,
        -- initiators space separated IP addresses or initiator names
        CREATE TABLE IF NOT EXISTS tgt_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            iqn TEXT NOT NULL UNIQUE,
            backing TEXT NOT NULL,
            initiators TEXT,
            extra TEXT,
            enabled INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS tgt_images (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE
        );

        -- NVMe over TCP: namespaces JSON [{path, nsid, enabled}], hosts JSON [nqn]
        CREATE TABLE IF NOT EXISTS nvmet_subsystems (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nqn TEXT NOT NULL UNIQUE,
            description TEXT,
            model TEXT,
            serial TEXT,
            allow_any INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            namespaces TEXT,
            hosts TEXT
        );

        CREATE TABLE IF NOT EXISTS nvmet_ports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            addr TEXT,
            port INTEGER DEFAULT 4420,
            adrfam TEXT DEFAULT 'ipv4'
        );

        CREATE TABLE IF NOT EXISTS nvmet_links (
            subsystem_id INTEGER NOT NULL REFERENCES nvmet_subsystems(id) ON DELETE CASCADE,
            port_id INTEGER NOT NULL REFERENCES nvmet_ports(id) ON DELETE CASCADE,
            PRIMARY KEY (subsystem_id, port_id)
        );

        -- bcachefs snapshot and scrub jobs; email: never, always, onerror
        CREATE TABLE IF NOT EXISTS bcachefs_snapshot_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subvolume TEXT NOT NULL,
            prefix TEXT NOT NULL,
            retention INTEGER DEFAULT 7,
            retention_unit TEXT DEFAULT 'count',
            readonly INTEGER DEFAULT 1,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'never',
            comment TEXT
        );
        CREATE TABLE IF NOT EXISTS bcachefs_scrub_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fs_uuid TEXT NOT NULL,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT
        );

        -- ZFS jobs (modules/zfs.py): snapshots of a dataset kept by count or
        -- age, scrubs of a pool ('*' = every online pool), and replication
        -- to another pool here or over SSH; email: never, always, onerror
        CREATE TABLE IF NOT EXISTS zfs_snapshot_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dataset TEXT NOT NULL,
            prefix TEXT NOT NULL,
            retention INTEGER DEFAULT 7,
            retention_unit TEXT DEFAULT 'count',
            min_free INTEGER DEFAULT 0,
            recursive INTEGER DEFAULT 0,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'never',
            comment TEXT
        );
        CREATE TABLE IF NOT EXISTS zfs_scrub_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pool TEXT NOT NULL,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT
        );
        CREATE TABLE IF NOT EXISTS zfs_replication_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dataset TEXT NOT NULL,
            dest TEXT NOT NULL,
            prefix TEXT DEFAULT 'replicate',
            mode TEXT DEFAULT 'local',
            host TEXT DEFAULT '',
            ssh_user TEXT DEFAULT 'root',
            ssh_port INTEGER DEFAULT 22,
            recursive INTEGER DEFAULT 0,
            raw INTEGER DEFAULT 0,
            retention INTEGER DEFAULT 0,
            nosnapshot INTEGER DEFAULT 0,
            bookmarks INTEGER DEFAULT 0,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT
        );

        -- Btrfs jobs (modules/btrfs.py), like the ZFS ones; send jobs copy
        -- read-only snapshots to another btrfs filesystem here or over SSH
        CREATE TABLE IF NOT EXISTS btrfs_snapshot_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subvolume TEXT NOT NULL,
            prefix TEXT NOT NULL,
            retention INTEGER DEFAULT 7,
            retention_unit TEXT DEFAULT 'count',
            min_free INTEGER DEFAULT 0,
            readonly INTEGER DEFAULT 1,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'never',
            comment TEXT
        );
        CREATE TABLE IF NOT EXISTS btrfs_scrub_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fs_uuid TEXT NOT NULL,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT
        );
        CREATE TABLE IF NOT EXISTS btrfs_balance_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fs_uuid TEXT NOT NULL,
            dusage INTEGER DEFAULT 50,
            musage INTEGER DEFAULT 30,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT
        );
        CREATE TABLE IF NOT EXISTS btrfs_send_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subvolume TEXT NOT NULL,
            dest TEXT NOT NULL,
            prefix TEXT DEFAULT 'send',
            mode TEXT DEFAULT 'local',
            host TEXT DEFAULT '',
            ssh_user TEXT DEFAULT 'root',
            ssh_port INTEGER DEFAULT 22,
            retention INTEGER DEFAULT 0,
            keep_dest INTEGER DEFAULT 0,
            nosnapshot INTEGER DEFAULT 0,
            cron TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT
        );

        -- Share links served by tn-share-server; path is the real path
        CREATE TABLE IF NOT EXISTS share_links (
            token TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            type TEXT NOT NULL,
            creator TEXT,
            created INTEGER NOT NULL,
            expires INTEGER DEFAULT 0,
            password TEXT,
            maxdownloads INTEGER DEFAULT 0,
            comment TEXT
        );

        -- anacron: period is days or @monthly/@yearly
        CREATE TABLE IF NOT EXISTS anacron_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            period TEXT NOT NULL,
            delay INTEGER DEFAULT 0,
            command TEXT NOT NULL,
            email INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            comment TEXT
        );

        -- fail2ban jails; logpath empty reads the systemd journal
        CREATE TABLE IF NOT EXISTS fail2ban_jails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            filter TEXT NOT NULL,
            port TEXT NOT NULL,
            logpath TEXT,
            maxretry INTEGER,      -- NULL: the page's defaults
            bantime INTEGER,
            enabled INTEGER DEFAULT 0,
            builtin INTEGER DEFAULT 0
        );

        -- Firewall rules beside the services' own (modules/firewall.py); sources
        -- are addresses or networks separated by spaces, for source 'custom'
        CREATE TABLE IF NOT EXISTS firewall_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            proto TEXT NOT NULL DEFAULT 'tcp',   -- tcp, udp or both
            ports TEXT NOT NULL,                 -- e.g. 8080,9000-9010
            source TEXT NOT NULL DEFAULT 'lan',  -- lan, anyone or custom
            sources TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1
        );

        -- APT mirror: repositories copied here with debmirror and served to other machines
        CREATE TABLE IF NOT EXISTS aptmirror_mirrors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            method TEXT DEFAULT 'http',
            host TEXT NOT NULL,
            root TEXT NOT NULL,
            dists TEXT NOT NULL,
            sections TEXT NOT NULL,
            arches TEXT,
            source INTEGER DEFAULT 0,
            i18n INTEGER DEFAULT 0,
            contents INTEGER DEFAULT 0,
            keyring TEXT DEFAULT 'debian',
            key TEXT,
            cron TEXT,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT,
            last_result TEXT,
            last_run DATETIME,
            size INTEGER
        );

        -- Reverse proxy: names served over HTTPS and passed on to an app (modules/proxy.py)
        CREATE TABLE IF NOT EXISTS proxy_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,           -- e.g. jellyfin.example.com
            target TEXT NOT NULL,                -- http(s)://host:port, or thothnas
            access TEXT DEFAULT 'lan',           -- lan or anyone
            login INTEGER DEFAULT 0,             -- the ThothNAS login first
            allow TEXT DEFAULT '',               -- users and @groups besides administrators
            enabled INTEGER DEFAULT 1,
            comment TEXT,
            cert TEXT DEFAULT '',                -- '' for the proxy's; acme, web or files
            cert_file TEXT DEFAULT '',
            key_file TEXT DEFAULT ''
        );

        -- Repositories: apt sources added on the page (thothnas-repo-<name>.sources), for a restore
        CREATE TABLE IF NOT EXISTS aptrepos_repos (
            name TEXT PRIMARY KEY,
            sources TEXT NOT NULL,
            key_name TEXT,
            key_data TEXT
        );

        -- Pinning rules made on the Repositories page (/etc/apt/preferences.d/thothnas-pin-*), for a restore
        CREATE TABLE IF NOT EXISTS aptrepos_pins (
            name TEXT PRIMARY KEY,
            text TEXT NOT NULL
        );

        -- iperf3 speed tests against other servers
        CREATE TABLE IF NOT EXISTS iperf3_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server TEXT NOT NULL,
            port INTEGER DEFAULT 5201,
            reverse INTEGER DEFAULT 0,
            duration INTEGER DEFAULT 10,
            cron TEXT,
            enabled INTEGER DEFAULT 1,
            email INTEGER DEFAULT 0,
            comment TEXT,
            last_result TEXT,
            last_run DATETIME
        );

        -- Disk power (bin/tn-spindown): a disk's settings, by its /dev/disk/by-id path.
        -- standby is the ATA timer value (0 = never), apm/aam 0 = leave as the disk has it
        CREATE TABLE IF NOT EXISTS spindown_disks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            devicefile TEXT NOT NULL UNIQUE,
            standby INTEGER DEFAULT 0,
            apm INTEGER DEFAULT 0,
            aam INTEGER DEFAULT 0,
            wcache TEXT DEFAULT ''
        );

        -- Disk speed (fio): each finished test, results as JSON (MB/s, IOPS, latency per pattern)
        CREATE TABLE IF NOT EXISTS diskbench_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created DATETIME DEFAULT CURRENT_TIMESTAMP,
            target TEXT NOT NULL,
            kind TEXT NOT NULL,
            description TEXT,
            size_mb INTEGER,
            seconds INTEGER,
            cached INTEGER DEFAULT 0,
            results TEXT
        );

        -- Dynamic DNS: names kept pointing at the NAS's public address (modules/ddns.py).
        -- ipv6: '' (none), 'web' or 'interface'; stopped: the provider refused for good
        -- (wrong login, unknown name), so it's not asked again until the entry is saved
        CREATE TABLE IF NOT EXISTS ddns_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider TEXT NOT NULL,
            hostname TEXT NOT NULL,
            username TEXT,
            secret TEXT,
            server TEXT,
            domain TEXT,
            ipv4 INTEGER DEFAULT 1,
            ipv6 TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            comment TEXT,
            last_ip4 TEXT,
            last_ip6 TEXT,
            last_result TEXT,
            last_run DATETIME,
            last_ok INTEGER DEFAULT 0,
            fail_count INTEGER DEFAULT 0,
            next_try INTEGER DEFAULT 0,
            stopped INTEGER DEFAULT 0
        );

        -- Power schedule: when the NAS turns off (or sleeps) and when the clock's wake alarm
        -- turns it on again (modules/powersched.py). Days are cron's: 0 = Sunday ... 6 = Saturday
        CREATE TABLE IF NOT EXISTS power_schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL DEFAULT 'poweroff',
            off_time TEXT NOT NULL,
            off_days TEXT NOT NULL DEFAULT '0123456',
            on_time TEXT DEFAULT '',
            on_days TEXT DEFAULT '0123456',
            wait_busy INTEGER DEFAULT 60,
            enabled INTEGER DEFAULT 1,
            comment TEXT,
            last_result TEXT,
            last_run DATETIME
        );

        -- API tokens (modules/apitokens.py, auth.api_token): a SHA-256 of the token, never the
        -- token itself. scope: 'full' (all its owner may do) or 'read' (GET only)
        CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            name TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            hint TEXT,
            scope TEXT NOT NULL DEFAULT 'full',
            created INTEGER NOT NULL,
            expires INTEGER,
            last_used INTEGER,
            last_address TEXT
        );

        -- S3 storage (modules/s3.py, Versity Gateway in Docker): its users, kept here so a
        -- restore or a new gateway gets them again; account: whose uid/gid uploads get
        CREATE TABLE IF NOT EXISTS s3_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            access_key TEXT NOT NULL UNIQUE,
            secret TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            account TEXT DEFAULT '',
            comment TEXT
        );

        -- S3 storage: who owns each bucket (a top-level folder); '' = the main keys
        CREATE TABLE IF NOT EXISTS s3_buckets (
            name TEXT PRIMARY KEY,
            owner TEXT DEFAULT ''
        );

        -- Roles (modules/roles.py): what members of a group may do on each section, beyond
        -- what every signed-in user gets. Capped at runtime by the section's grantable level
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

        -- Antivirus (ClamAV): folder scans and folders scanned on access
        CREATE TABLE IF NOT EXISTS clamav_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL,
            cron TEXT,
            enabled INTEGER DEFAULT 1,
            action TEXT DEFAULT 'report',
            email TEXT DEFAULT '',
            comment TEXT,
            last_result TEXT,
            last_run DATETIME
        );
        CREATE TABLE IF NOT EXISTS clamav_onaccess (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE
        );

        -- Samba shares
        CREATE TABLE IF NOT EXISTS samba_shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            path TEXT NOT NULL,
            comment TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            readonly INTEGER DEFAULT 0,
            browseable INTEGER DEFAULT 1,
            guest TEXT DEFAULT 'no',
            users_rw TEXT DEFAULT '',
            users_ro TEXT DEFAULT '',
            recycle INTEGER DEFAULT 0,
            timemachine INTEGER DEFAULT 0,
            timemachine_size TEXT DEFAULT '',
            hidedot INTEGER DEFAULT 0,
            inherit INTEGER DEFAULT 0,
            extra TEXT DEFAULT ''
        );

        -- rsync: copy jobs, and the rsync server's modules and users
        -- (modules/rsync.py). The server users' passwords are kept in plain
        -- text because rsyncd's secrets file needs them that way.
        CREATE TABLE IF NOT EXISTS rsync_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            mode TEXT DEFAULT 'local',
            source TEXT NOT NULL,
            dest TEXT NOT NULL,
            password TEXT DEFAULT '',
            ssh_port INTEGER DEFAULT 22,
            cron TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            quiet INTEGER DEFAULT 0,
            archive INTEGER DEFAULT 1,
            delete_missing INTEGER DEFAULT 0,
            compress INTEGER DEFAULT 0,
            hardlinks INTEGER DEFAULT 0,
            acls INTEGER DEFAULT 0,
            xattrs INTEGER DEFAULT 0,
            partial INTEGER DEFAULT 0,
            dryrun INTEGER DEFAULT 0,
            extra TEXT DEFAULT '',
            comment TEXT DEFAULT '',
            last_result TEXT,
            last_run DATETIME
        );
        CREATE TABLE IF NOT EXISTS rsync_modules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            path TEXT NOT NULL,
            comment TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            readonly INTEGER DEFAULT 0,
            writeonly INTEGER DEFAULT 0,
            list INTEGER DEFAULT 1,
            uid TEXT DEFAULT '',
            gid TEXT DEFAULT '',
            users_rw TEXT DEFAULT '',
            users_ro TEXT DEFAULT '',
            hosts_allow TEXT DEFAULT '',
            hosts_deny TEXT DEFAULT '',
            maxconn INTEGER DEFAULT 0,
            extra TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS rsync_users (
            name TEXT PRIMARY KEY,
            password TEXT NOT NULL
        );

        -- Entries ThothNAS writes to /etc/hosts (modules/network.py); names
        -- are separated by spaces.
        CREATE TABLE IF NOT EXISTS network_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            address TEXT NOT NULL,
            names TEXT NOT NULL,
            comment TEXT DEFAULT ''
        );

        -- Network interfaces ThothNAS sets up with netplan (modules/network.py):
        -- the wanted setup, applied as a whole. kind is ethernet, bridge, bond
        -- or vlan; members (bridge, bond) are names, separated by spaces.
        CREATE TABLE IF NOT EXISTS network_ifaces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL DEFAULT 'ethernet',
            members TEXT DEFAULT '',
            vlan_id INTEGER,
            vlan_link TEXT DEFAULT '',
            bond_mode TEXT DEFAULT 'active-backup',
            stp INTEGER DEFAULT 0,
            ipv4 TEXT DEFAULT 'dhcp',
            addresses4 TEXT DEFAULT '',
            gateway4 TEXT DEFAULT '',
            ipv6 TEXT DEFAULT 'auto',
            addresses6 TEXT DEFAULT '',
            gateway6 TEXT DEFAULT '',
            mtu INTEGER,
            wol INTEGER DEFAULT 0
        );

        -- MicroVMs (Firecracker). VMs, networks and disks refer to each
        -- other by name, which is fixed once created; the scripts get them
        -- as JSON files under /etc/thothnas/microvm (modules/microvm.py).
        CREATE TABLE IF NOT EXISTS microvm_vms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            enabled INTEGER DEFAULT 1,
            autostart INTEGER DEFAULT 0,
            vcpus INTEGER DEFAULT 1,
            memory_mib INTEGER DEFAULT 512,
            image_ref TEXT NOT NULL,
            network TEXT NOT NULL,
            mac TEXT DEFAULT '',
            bootargs TEXT DEFAULT 'console=ttyS0 reboot=k panic=1 pci=off',
            jailer INTEGER DEFAULT 0,
            jail_uid INTEGER DEFAULT 0,
            shutdown_timeout INTEGER DEFAULT 30,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS microvm_networks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            type TEXT DEFAULT 'nat',
            bridge TEXT DEFAULT '',
            subnet TEXT DEFAULT '',
            dhcp INTEGER DEFAULT 1,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS microvm_images (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            arch TEXT NOT NULL,
            version TEXT DEFAULT '',
            source_url TEXT DEFAULT '',
            size_bytes INTEGER DEFAULT 0,
            imported TEXT DEFAULT '',
            UNIQUE (name, arch, version)
        );
        CREATE TABLE IF NOT EXISTS microvm_disks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vm_name TEXT NOT NULL,
            name TEXT NOT NULL,
            folder TEXT DEFAULT '',
            size_mib INTEGER DEFAULT 1024,
            fstype TEXT DEFAULT 'ext4',
            readonly INTEGER DEFAULT 0,
            backup INTEGER DEFAULT 1,
            notes TEXT DEFAULT '',
            UNIQUE (vm_name, name)
        );
        CREATE TABLE IF NOT EXISTS microvm_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vm_name TEXT NOT NULL,
            path TEXT NOT NULL,
            keep INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            cron TEXT DEFAULT '',
            email TEXT DEFAULT '',
            comment TEXT DEFAULT ''
        );

        -- Scripts
        CREATE TABLE IF NOT EXISTS scripts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            extension TEXT DEFAULT 'sh',
            body TEXT,
            description TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS script_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            script_id INTEGER REFERENCES scripts(id) ON DELETE CASCADE,
            args TEXT,
            enabled INTEGER DEFAULT 1,
            cron TEXT,
            email TEXT,
            log_days INTEGER DEFAULT 30,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS script_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id INTEGER REFERENCES script_jobs(id) ON DELETE CASCADE,
            started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            finished_at DATETIME,
            exit_code INTEGER,
            output TEXT
        );

        -- Scripts: commands and scripts run by hand, by whom, and what they printed.
        -- script is the script's name (kept if it's deleted); NULL for a command.
        CREATE TABLE IF NOT EXISTS command_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            command TEXT NOT NULL,
            script_id INTEGER,
            script TEXT,
            args TEXT,
            username TEXT,
            task_id TEXT,
            started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            finished_at DATETIME,
            exit_code INTEGER,
            stopped INTEGER DEFAULT 0,
            output TEXT
        );

        -- WireGuard
        CREATE TABLE IF NOT EXISTS wg_tunnels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            interface TEXT NOT NULL UNIQUE,
            private_key TEXT,
            public_key TEXT,
            listen_port INTEGER DEFAULT 51820,
            address TEXT NOT NULL,
            dns TEXT,
            mtu INTEGER DEFAULT 1420,
            post_up TEXT,
            post_down TEXT,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS wg_clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            tunnel_id INTEGER NOT NULL REFERENCES wg_tunnels(id) ON DELETE CASCADE,
            private_key TEXT,
            public_key TEXT,
            preshared_key TEXT,
            address TEXT NOT NULL,
            dns TEXT,
            allowed_ips TEXT DEFAULT '0.0.0.0/0, ::/0',
            endpoint TEXT,
            keepalive INTEGER DEFAULT 25,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        -- The NAS as a client of someone else's WireGuard server. mode is
        -- 'networks' (route allowed_ips only) or 'all' (all internet traffic).
        CREATE TABLE IF NOT EXISTS wg_remotes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            interface TEXT NOT NULL UNIQUE,
            private_key TEXT,
            public_key TEXT,
            address TEXT NOT NULL,
            dns TEXT,
            mtu INTEGER,
            peer_public_key TEXT NOT NULL,
            preshared_key TEXT,
            endpoint TEXT NOT NULL,
            allowed_ips TEXT,
            keepalive INTEGER DEFAULT 25,
            mode TEXT DEFAULT 'networks',
            killswitch INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- NFS
        CREATE TABLE IF NOT EXISTS nfs_exports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL,
            comment TEXT,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS nfs_clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            export_id INTEGER NOT NULL REFERENCES nfs_exports(id) ON DELETE CASCADE,
            host TEXT NOT NULL,
            options TEXT DEFAULT 'rw,sync,no_subtree_check'
        );

        -- Filesystems / fstab
        CREATE TABLE IF NOT EXISTS fs_mounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device TEXT NOT NULL,
            mountpoint TEXT NOT NULL,
            fstype TEXT NOT NULL,
            options TEXT DEFAULT 'defaults',
            dump INTEGER DEFAULT 0,
            passno INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- Settings
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- Error log (modules/errors.py); count/first_seen merge repeats
        CREATE TABLE IF NOT EXISTS error_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            detail TEXT DEFAULT '',
            username TEXT,
            count INTEGER DEFAULT 1,
            first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- Dashboard graphs (modules/metrics.py): one row per minute; rates
        -- in bytes per second
        CREATE TABLE IF NOT EXISTS metrics_samples (
            ts INTEGER PRIMARY KEY,
            cpu REAL, mem REAL, load1 REAL,
            net_rx REAL, net_tx REAL, disk_read REAL, disk_write REAL
        );

        -- Notifications (modules/notify.py). level is the least serious a
        -- channel is sent; config is JSON
        CREATE TABLE IF NOT EXISTS notify_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            level TEXT DEFAULT 'info',
            config TEXT DEFAULT '{}',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        -- mode: now, or daily/weekly while waiting for the summary
        -- (digest_id is then the summary that carried it, -1 if none went out,
        -- -2 if it was discarded)
        CREATE TABLE IF NOT EXISTS notify_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            event TEXT NOT NULL,
            level TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT DEFAULT '',
            html INTEGER DEFAULT 0,
            mode TEXT DEFAULT 'now',
            digest_id INTEGER
        );
        CREATE INDEX IF NOT EXISTS notify_messages_held ON notify_messages (mode, digest_id);
        -- state: pending, sending, sent, failed, discarded
        CREATE TABLE IF NOT EXISTS notify_deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            channel_id INTEGER NOT NULL,
            state TEXT NOT NULL,
            attempts INTEGER DEFAULT 0,
            next_try INTEGER DEFAULT 0,
            last_error TEXT DEFAULT '',
            sent_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS notify_deliveries_due ON notify_deliveries (state, next_try);
        CREATE INDEX IF NOT EXISTS notify_deliveries_message ON notify_deliveries (message_id);
        -- Problems that last (modules/notify.py alert()), by key such as space:/srv/data
        CREATE TABLE IF NOT EXISTS notify_state (
            key TEXT PRIMARY KEY,
            level TEXT,
            subject TEXT,
            since INTEGER,
            last_sent INTEGER
        );

        -- Duplicates (modules/dedupe.py): the last scan's results, sets of
        -- identical files of one size
        CREATE TABLE IF NOT EXISTS dedupe_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            size INTEGER NOT NULL,
            copies INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS dedupe_files (
            group_id INTEGER NOT NULL,
            path TEXT NOT NULL,
            mtime REAL
        );
        CREATE INDEX IF NOT EXISTS dedupe_files_group ON dedupe_files (group_id);

        -- Clean up (modules/cleanup.py): the last scan of each filesystem, as JSON
        CREATE TABLE IF NOT EXISTS cleanup_scans (
            mountpoint TEXT PRIMARY KEY,
            data TEXT NOT NULL
        );

        -- Per-user preferences (appearance, sidebar); value is JSON
        CREATE TABLE IF NOT EXISTS user_prefs (
            username TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (username, key)
        );

        -- Systems (modules/systems.py): other ThothNAS servers run from this
        -- one, with the key each gave us and its pinned HTTPS certificate
        CREATE TABLE IF NOT EXISTS systems (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            peer_id INTEGER NOT NULL,
            key TEXT NOT NULL,
            cert_sha256 TEXT,
            version TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        -- ...and the systems allowed to run this one, with the key we gave each
        CREATE TABLE IF NOT EXISTS system_peers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            key TEXT NOT NULL,
            address TEXT,
            added_by TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_used DATETIME
        );

        -- Logins not signed out (auth.py): the cookie can't be taken back,
        -- so one whose id is gone from here is logged out
        CREATE TABLE IF NOT EXISTS login_sessions (
            sid TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created REAL NOT NULL,
            last_seen REAL NOT NULL
        );

        -- Two-factor login (modules/twofactor.py): each user's authenticator
        -- secret (enabled = 0 while being set up), hashes of unused recovery
        -- codes, and the last time step accepted, so a code works only once
        CREATE TABLE IF NOT EXISTS twofactor_users (
            username TEXT PRIMARY KEY,
            secret TEXT NOT NULL,
            enabled INTEGER DEFAULT 0,
            recovery TEXT DEFAULT '[]',
            last_step INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        -- iSCSI disks (modules/iscsi.py): targets on other machines this one connects to
        CREATE TABLE IF NOT EXISTS iscsi_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host TEXT NOT NULL,
            port INTEGER DEFAULT 3260,
            iqn TEXT NOT NULL,
            username TEXT DEFAULT '',
            password TEXT DEFAULT '',
            autologin INTEGER DEFAULT 1,
            comment TEXT DEFAULT ''
        );

        -- USB Backup (modules/usbbackup.py): copies started by plugging in a
        -- drive, known by its filesystem's UUID
        CREATE TABLE IF NOT EXISTS usbbackup_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            uuid TEXT NOT NULL,
            label TEXT DEFAULT '',
            direction TEXT DEFAULT 'to',
            folder TEXT NOT NULL,
            subfolder TEXT DEFAULT '',
            delete_missing INTEGER DEFAULT 0,
            eject INTEGER DEFAULT 1,
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'always',
            comment TEXT DEFAULT '',
            last_result TEXT,
            last_run DATETIME
        );

        -- Cloud Sync (modules/cloudsync.py): rclone remotes, written to
        -- /etc/thothnas/rclone.conf, and the jobs copying to and from them
        CREATE TABLE IF NOT EXISTS cloudsync_remotes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            type TEXT NOT NULL,
            host TEXT DEFAULT '',
            username TEXT DEFAULT '',
            password TEXT DEFAULT '',
            region TEXT DEFAULT '',
            root TEXT DEFAULT '',
            token TEXT DEFAULT '',
            custom TEXT DEFAULT '',
            crypt_password TEXT DEFAULT '',
            crypt_salt TEXT DEFAULT '',
            comment TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS cloudsync_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            remote_id INTEGER NOT NULL,
            local_path TEXT NOT NULL,
            remote_path TEXT DEFAULT '',
            direction TEXT DEFAULT 'push',
            mode TEXT DEFAULT 'copy',
            excludes TEXT DEFAULT '',
            bwlimit TEXT DEFAULT '',
            extra TEXT DEFAULT '',
            cron TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            email TEXT DEFAULT 'onerror',
            comment TEXT DEFAULT '',
            last_result TEXT,
            last_run DATETIME
        );
        """)
        # Scheduled jobs that run later when missed (modules/catchup.py), and
        # when each was last started, in seconds since the epoch
        conn.execute("CREATE TABLE IF NOT EXISTS job_catchup (kind TEXT NOT NULL, job_id INTEGER NOT NULL, "
                     "schedule TEXT NOT NULL, started INTEGER NOT NULL, PRIMARY KEY (kind, job_id))")
        # mDNS announcements added by hand (modules/avahi.py); txt is one key=value per line
        conn.execute("CREATE TABLE IF NOT EXISTS avahi_services (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "name TEXT NOT NULL, type TEXT NOT NULL, port INTEGER NOT NULL, txt TEXT DEFAULT '', "
                     "enabled INTEGER DEFAULT 1, comment TEXT DEFAULT '')")
        # Columns added after the initial schema
        for table in ("rsync_jobs", "borg_archives", "restic_jobs", "cloudsync_jobs", "script_jobs"):
            _add_column(conn, table, "catchup", "INTEGER DEFAULT 0")
        _add_column(conn, "kvm_backups", "incremental", "INTEGER DEFAULT 0")
        # Script jobs (modules/scripts.py): a command in place of a script, and who runs it ("" = root)
        _add_column(conn, "script_jobs", "command", "TEXT")
        _add_column(conn, "script_jobs", "run_as", "TEXT")
        # Imported Dockerfiles are built in their own folder; NULL means <stacks folder>/dockerfiles/<name>
        _add_column(conn, "compose_dockerfiles", "path", "TEXT")
        _add_column(conn, "kvm_backups", "full_interval", "INTEGER DEFAULT 0")
        # APT mirror: "copy" (debmirror) or "cache" (nginx fetches what clients ask for)
        _add_column(conn, "aptmirror_mirrors", "mode", "TEXT DEFAULT 'copy'")
        _add_column(conn, "kvm_backups", "poweroff", "INTEGER DEFAULT 0")
        _add_column(conn, "kvm_backups", "samefmt", "INTEGER DEFAULT 0")
        _add_column(conn, "kvm_backups", "email", "TEXT")
        # BorgBackup (modules/borgbackup.py): repository state and compacting
        _add_column(conn, "borg_repos", "initialized", "INTEGER DEFAULT 0")
        _add_column(conn, "borg_repos", "mountpoint", "TEXT")
        _add_column(conn, "borg_repos", "compact_cron", "TEXT")
        _add_column(conn, "borg_repos", "compact_threshold", "INTEGER DEFAULT 10")
        _add_column(conn, "borg_repos", "compact_email", "TEXT")
        # Where a mount move left a repository that borg hasn't taken in yet
        _add_column(conn, "borg_repos", "moved_from", "TEXT")
        # Compacting a client's repositories on this side (append-only clients can't)
        _add_column(conn, "borg_serves", "compact_cron", "TEXT")
        _add_column(conn, "borg_serves", "compact_threshold", "INTEGER DEFAULT 10")
        _add_column(conn, "borg_serves", "compact_email", "TEXT")
        # and backup job options
        for col, decl in (("compression_level", "INTEGER DEFAULT 0"), ("onefs", "INTEGER DEFAULT 0"),
                          ("basedir", "TEXT"), ("ratelimit", "INTEGER DEFAULT 0"), ("list_files", "INTEGER DEFAULT 0"),
                          ("compact", "INTEGER DEFAULT 0"), ("compact_threshold", "INTEGER DEFAULT 10"),
                          ("last_run", "DATETIME"), ("last_rc", "INTEGER")):
            _add_column(conn, "borg_archives", col, decl)
        _add_column(conn, "compose_jobs", "filter", "TEXT")
        _add_column(conn, "compose_jobs", "email", "TEXT")
        # Stacks a job leaves out (globs), and whether its pulls skip images built here
        _add_column(conn, "compose_jobs", "exclude", "TEXT")
        _add_column(conn, "compose_jobs", "skip_local", "INTEGER DEFAULT 0")
        # Notify when a reading is over this (modules/notifications.py)
        _add_column(conn, "tempmon_sensors", "alert_above", "REAL")
        # The scheduled run that sent it (jobrunner.py sets TN_NOTIFY_RUN)
        _add_column(conn, "notify_messages", "run", "TEXT")
        # Writes to the system disk, and into the write cache (modules/writecache.py)
        _add_column(conn, "metrics_samples", "sys_write", "REAL")
        _add_column(conn, "metrics_samples", "wc_write", "REAL")
        _add_column(conn, "metrics_samples", "wc_held", "REAL")
        # Keep at least this much free by pruning older snapshots (modules/snapshots.py)
        _add_column(conn, "bcachefs_snapshot_jobs", "min_free", "INTEGER DEFAULT 0")
        # Show the snapshots of the share's folder as Previous Versions in Windows
        _add_column(conn, "samba_shares", "previous_versions", "INTEGER DEFAULT 0")
        # MergerFS minimum free space. Pools from before had fixed mount
        # options; they become the pool's own, editable ones
        if "minfreespace" not in [c["name"] for c in conn.execute("PRAGMA table_info(mergerfs_pools)")]:
            _add_column(conn, "mergerfs_pools", "minfreespace", "INTEGER DEFAULT 4")
            conn.execute("UPDATE mergerfs_pools SET options = 'defaults,cache.files=off,dropcacheonclose=true'"
                         " || CASE WHEN COALESCE(options, '') = '' THEN '' ELSE ',' || options END")
        _add_column(conn, "mergerfs_pools", "minfreespaceunit", "TEXT DEFAULT 'G'")
        # A job run from the Run button and ended with Stop (Run History shows "Stopped")
        _add_column(conn, "script_logs", "stopped", "INTEGER DEFAULT 0")
        # restic: skip folders holding one of these files (--exclude-if-present)
        _add_column(conn, "restic_jobs", "exclude_if_present", "TEXT")
        # fail2ban: a jail's bans also cover Docker containers' published ports
        _add_column(conn, "fail2ban_jails", "docker", "INTEGER DEFAULT 0")
        # API tokens: the owner's uid, so a new account with the same name doesn't get them
        _add_column(conn, "api_tokens", "uid", "INTEGER")
        # Network: a Wi-Fi card's networks and country, as JSON (modules/network.py)
        _add_column(conn, "network_ifaces", "wifi", "TEXT DEFAULT ''")
        # The NetworkManager profile a row being edited came from
        _add_column(conn, "network_ifaces", "uuid", "TEXT DEFAULT ''")
        # The MAC address of a card that ThothNAS's settings have to give its name
        _add_column(conn, "network_ifaces", "mac", "TEXT DEFAULT ''")
        # iSCSI targets: CHAP logins as fields, for LIO as well as tgt
        for col in ("chap_user", "chap_password", "mutual_user", "mutual_password"):
            _add_column(conn, "tgt_targets", col, "TEXT DEFAULT ''")
        # ZFS replication that fetches (mode 'pull'): how many snapshots to keep here
        _add_column(conn, "zfs_replication_jobs", "dest_retention", "INTEGER DEFAULT 0")
        # Running other systems became something to turn on; where some were
        # added already, it's on, so they keep working
        conn.execute("INSERT OR IGNORE INTO settings (key, value) SELECT 'systems_run_others', '1' "
                     "WHERE EXISTS (SELECT 1 FROM systems)")
    # Passwords, keys and two-factor secrets are in it, and other people may
    # have accounts here: root only (sqlite gives -wal and -shm the same mode)
    for path in (get_db_file(), get_db_file() + "-wal", get_db_file() + "-shm"):
        try:
            os.chmod(path, 0o600)
        except FileNotFoundError:
            pass
    logger.info(f"Database initialized at {get_db_file()}")


def _add_column(conn, table, column, decl):
    cols = [c["name"] for c in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def get_setting(key, default=None):
    with get_db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row and row["value"] is not None else default


def get_settings(prefix):
    """Return {key-without-prefix: value} for all settings starting with prefix."""
    # A range rather than LIKE: LIKE ignores case and takes _ in a prefix
    # for any character, and can't use the key's index
    with get_db() as conn:
        rows = conn.execute("SELECT key, value FROM settings WHERE key >= ? AND key < ?",
                            (prefix, prefix + "\U0010ffff")).fetchall()
    return {r["key"][len(prefix):]: r["value"] for r in rows}


def set_setting(key, value):
    set_settings({key: value})


def set_settings(values: dict):
    """Set several settings in one transaction."""
    with get_db() as conn:
        conn.executemany(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
            [(k, None if v is None else str(v)) for k, v in values.items()])


# --- Visual Database Editor Routes ---

@db_bp.route("/")
@login_required
def db_editor():
    with get_db() as conn:
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
    table_names = [t["name"] for t in tables]
    return render_template("db_editor.html", tables=table_names)


@db_bp.route("/api/tables")
@login_required
def api_tables():
    with get_db() as conn:
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
    return jsonify([t["name"] for t in tables])


@db_bp.route("/api/table/<name>")
@login_required
def api_table_data(name):
    # Sanitize table name - only allow alphanumeric and underscore
    if not name.replace("_", "").isalnum():
        return jsonify({"error": _("Invalid table name")}), 400
    with get_db() as conn:
        # Get column info
        cols = conn.execute(f"PRAGMA table_info({name})").fetchall()
        columns = [{"name": c["name"], "type": c["type"], "pk": bool(c["pk"]), "notnull": bool(c["notnull"])} for c in cols]
        # Get rows
        page = request.args.get("page", 1, type=int)
        per_page = request.args.get("per_page", 50, type=int)
        offset = (page - 1) * per_page
        rows = conn.execute(f"SELECT * FROM {name} LIMIT ? OFFSET ?", (per_page, offset)).fetchall()
        total = conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
    return jsonify({
        "columns": columns,
        "rows": [dict(r) for r in rows],
        "total": total,
        "page": page,
        "per_page": per_page,
    })


def _unknown_columns(conn, table, data) -> str:
    """An error when the table doesn't exist or data names a column it
    doesn't have; names reach the SQL only once they're known to be real."""
    known = {c["name"] for c in conn.execute(f'PRAGMA table_info("{table}")')}
    if not known:
        return _("no table named %(table)s", table=table)
    unknown = sorted(str(k) for k in data if k not in known)
    return _("no column named %(columns)s in %(table)s", columns=", ".join(unknown), table=table) if unknown else ""


@db_bp.route("/api/table/<name>/row", methods=["POST"])
@login_required
def api_insert_row(name):
    if not name.replace("_", "").isalnum():
        return jsonify({"error": _("Invalid table name")}), 400
    data = request.json or {}
    if not data:
        return jsonify({"error": _("No data provided")}), 400
    with get_db() as conn:
        bad = _unknown_columns(conn, name, data)
        if bad:
            return jsonify({"error": bad}), 400
        cols = ", ".join(f'"{k}"' for k in data)
        placeholders = ", ".join(["?"] * len(data))
        conn.execute(f'INSERT INTO "{name}" ({cols}) VALUES ({placeholders})', list(data.values()))
    return jsonify({"ok": True})


@db_bp.route("/api/table/<name>/row/<int:row_id>", methods=["PUT"])
@login_required
def api_update_row(name, row_id):
    if not name.replace("_", "").isalnum():
        return jsonify({"error": _("Invalid table name")}), 400
    data = request.json or {}
    if not data:
        return jsonify({"error": _("No data provided")}), 400
    # Find primary key column
    with get_db() as conn:
        bad = _unknown_columns(conn, name, data)
        if bad:
            return jsonify({"error": bad}), 400
        cols = conn.execute(f'PRAGMA table_info("{name}")').fetchall()
        pk_col = next((c["name"] for c in cols if c["pk"]), "id")
        set_clause = ", ".join(f'"{k}" = ?' for k in data)
        conn.execute(f'UPDATE "{name}" SET {set_clause} WHERE "{pk_col}" = ?', list(data.values()) + [row_id])
    return jsonify({"ok": True})


@db_bp.route("/api/table/<name>/row/<int:row_id>", methods=["DELETE"])
@login_required
def api_delete_row(name, row_id):
    if not name.replace("_", "").isalnum():
        return jsonify({"error": _("Invalid table name")}), 400
    with get_db() as conn:
        cols = conn.execute(f"PRAGMA table_info({name})").fetchall()
        pk_col = next((c["name"] for c in cols if c["pk"]), "id")
        conn.execute(f"DELETE FROM {name} WHERE {pk_col} = ?", (row_id,))
    return jsonify({"ok": True})


@db_bp.route("/api/query", methods=["POST"])
@login_required
def api_raw_query():
    sql = (request.json or {}).get("sql", "").strip()
    if not sql:
        return jsonify({"error": _("No SQL provided")}), 400
    # Only allow SELECT for raw queries (safety)
    if not sql.upper().startswith("SELECT"):
        return jsonify({"error": _("Only SELECT queries allowed in raw query interface")}), 400
    with get_db() as conn:
        try:
            rows = conn.execute(sql).fetchall()
            if rows:
                columns = list(rows[0].keys())
                data = [dict(r) for r in rows]
            else:
                columns = []
                data = []
        except Exception as e:
            return jsonify({"error": str(e)}), 400
    return jsonify({"columns": columns, "rows": data})
