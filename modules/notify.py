#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Notifications: the one way ThothNAS tells its owner about something.

    from modules import notify
    notify.send("job", "Backup 'photos' failed", output, level="error")

Each kind of notification (EVENTS) is off, sent right away, or collected
into a daily or weekly summary; the owner picks that on the Notifications
page. A message goes to every enabled channel (email, ntfy, Telegram, ...)
whose minimum level it reaches. Messages are queued in the database and a
thread in the server sends them, retrying for a day, so nothing is lost
while the internet is down. Outside the server (cron jobs, tn-notify) the
sender tries once itself and leaves the retries to the server.

Problems that last (a full disk, a degraded array) go through alert(),
which sends when the problem starts, reminds every few hours and says
when it's over. Programs that don't run as root drop messages in SPOOL_DIR
through bin/tn-notify.
"""

import base64
import html as htmllib
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from db import get_db, get_settings, set_setting
from i18n import N_, gettext as _

logger = logging.getLogger(__name__)

LEVELS = ("info", "warning", "error")
MODES = ("off", "now", "daily", "weekly")
PREFIX = "notify_"
# digest_id of a message held for a summary that was discarded instead
DISCARDED = -2

# id -> (group, name, description, default mode). bin/tn-notify --event takes these ids.
EVENTS = {
    "job": (N_("Jobs"), N_("Job results"),
            N_("Backups, scripts and other scheduled jobs, when the job's own setting says to notify"), "now"),
    "jobfail": (N_("Jobs"), N_("A scheduled job failed"), N_("Any scheduled job that ends with an error"), "now"),
    "error": ("ThothNAS", N_("Something went wrong in ThothNAS"),
              N_("Tasks that failed and crashes, as listed on the Errors page"), "daily"),
    "boot": ("ThothNAS", N_("The system started"), N_("After a restart, and after a power cut or crash"), "now"),
    "smart": (N_("Disks"), N_("Disk health (SMART)"), N_("A disk reports failing health, bad sectors, a failed "
                                                       "self-test or is too hot"), "now"),
    "raid": (N_("Disks"), N_("RAID array problems"), N_("A RAID array is missing a disk, and when it's whole again"),
             "now"),
    "zfs": (N_("Disks"), N_("ZFS pool problems"), N_("A pool is degraded or has errors, and when it's healthy again"),
            "now"),
    "btrfs": (N_("Disks"), N_("btrfs disk errors"), N_("A btrfs filesystem counts read, write or checksum errors"),
              "now"),
    "space": (N_("Disks"), N_("Filesystems filling up"), N_("A filesystem passes the limits set below"), "now"),
    "temperature": (N_("System"), N_("Sensor over its limit"), N_("A sensor on the Temperatures page goes over the "
                                                                  "limit set for it"), "now"),
    "ups": (N_("System"), N_("Power and UPS"), N_("Power failures, low battery and the UPS's other events"), "now"),
    "gpu": (N_("System"), N_("NVIDIA driver problems"), N_("A kernel starts without the NVIDIA driver built for it, "
                                                          "or the driver didn't load"), "now"),
    "power": (N_("System"), N_("Power schedule"), N_("The power schedule turned the NAS off, or waited for or "
                                                    "skipped it because the NAS was busy"), "daily"),
    "service": (N_("System"), N_("A service failed"), N_("A system service stopped with an error"), "now"),
    "restart": (N_("System"), N_("Restart needed"), N_("An update only takes effect after a restart, until the "
                                                      "system is restarted"), "now"),
    "updates": (N_("System"), N_("Updates available"), N_("New package updates are waiting to be installed"),
                "weekly"),
    "autoupdate": (N_("System"), N_("Automatic updates"), N_("What automatic updates installed, and when they "
                                                            "failed"), "daily"),
    "images": ("Docker", N_("Container image updates"), N_("Newer versions of the images your containers use are "
                                                          "out"), "weekly"),
    "ddns": (N_("Network"), N_("Dynamic DNS"), N_("The NAS's public address changed, or a name couldn't be "
                                                 "updated"), "now"),
    "fail2ban": (N_("Security"), N_("Address banned"), N_("fail2ban blocked an address after failed logins"),
                 "daily"),
    "firewall": (N_("Security"), N_("Firewall change undone"), N_("A change on the Firewall page wasn't kept in "
                                                                 "time, so the rules from before it came back"),
                 "now"),
    "virus": (N_("Security"), N_("Virus found"), N_("The antivirus found something"), "now"),
    "cert": (N_("Security"), N_("HTTPS certificate"), N_("The certificate couldn't be renewed, or runs out soon"),
             "now"),
    "other": (N_("Other"), N_("Other messages"), N_("Messages from programs that don't say what they are about"),
              "now"),
}
# Set by jobrunner.py for a scheduled run, and inherited by what it starts
# (tn-notify in a script), so it can tell whether the job reported its own failure
RUN_ENV = "TN_NOTIFY_RUN"


def reported_failure(run) -> bool:
    """Whether a job notification about a failure was sent during this run."""
    with get_db() as conn:
        return conn.execute("SELECT 1 FROM notify_messages WHERE run = ? AND event = 'job' AND level = 'error'",
                            (run,)).fetchone() is not None


# Always sent right away, whatever the settings
TEST_EVENT = "test"
DIGEST_EVENT = "digest"

DEFAULTS = {"daily_hour": "8", "weekly_day": "0", "repeat_hours": "24",
            **{f"mode_{e}": v[3] for e, v in EVENTS.items()}}
WEEKDAYS = (N_("Monday"), N_("Tuesday"), N_("Wednesday"), N_("Thursday"), N_("Friday"), N_("Saturday"),
            N_("Sunday"))

SPOOL_DIR = "/var/spool/thothnas-notify"
SPOOL_GROUP = "thothnas-notify"
SPOOL_MAX = 256 * 1024

KEEP_MESSAGES = 1000
KEEP_DAYS = 60
MAX_SUBJECT = 300
MAX_BODY = 200 * 1024
# A delivery is tried this many times, with waits growing to an hour: about a day
MAX_ATTEMPTS = 27
# More than this many of one event in an hour: the rest wait for the daily summary
FLOOD_LIMIT = 30
TIMEOUT = 20

# No control characters either: \s leaves most of them in
EMAIL_RE = re.compile(r"^[^\s\x00-\x1f\x7f@<>,;\"]+@[^\s\x00-\x1f\x7f@<>,;\"]+\.[^\s\x00-\x1f\x7f@<>,;\"]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$|^\[[0-9A-Fa-f:.]+\]$")
URL_RE = re.compile(r"^https?://[^\s/$.?#][^\s]*$")


def host() -> str:
    return socket.gethostname()


def _rank(level) -> int:
    return LEVELS.index(level) if level in LEVELS else 0


def guess_level(subject) -> str:
    """For messages that don't say: from words like FAILED or WARNING in the subject."""
    s = (subject or "").lower()
    if re.search(r"fail|error|severe|critical|infected|virus", s):
        return "error"
    if re.search(r"warn", s):
        return "warning"
    return "info"


def settings() -> dict:
    s = dict(DEFAULTS)
    s.update({k: v for k, v in get_settings(PREFIX).items() if k in DEFAULTS and v is not None})
    return s


def mode(event) -> str:
    if event in (TEST_EVENT, DIGEST_EVENT):
        return "now"
    m = settings().get(f"mode_{event}", "now")
    return m if m in MODES else "now"


def strip_html(text) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", "", text)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</li>|</h\d>|</tr>|</pre>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n{3,}", "\n\n", htmllib.unescape(text)).strip()


# --- Channels ---
# kind -> {name, fields: [(key, label, type)], secret: keys never sent back to the page}

KINDS = {
    "email": {"name": N_("Email"), "secret": ("password",), "fields": [
        ("to", N_("Send to (addresses separated by commas)"), "text"),
        ("host", N_("SMTP server"), "text"), ("port", N_("Port"), "number"),
        ("security", N_("Encryption"), "select:starttls=" + N_("STARTTLS (port 587)") + ",tls=" + N_("TLS (port 465)")
         + ",none=" + N_("None (port 25)")),
        ("username", N_("User name (empty if the server doesn't need a login)"), "text"),
        ("password", N_("Password or app password"), "password"),
        ("sender", N_("From address (empty: the user name)"), "text")]},
    "ntfy": {"name": "ntfy", "secret": ("token",), "fields": [
        ("url", N_("Server"), "text"), ("topic", N_("Topic"), "text"),
        ("token", N_("Access token (empty for a public topic)"), "password")]},
    "gotify": {"name": "Gotify", "secret": ("token",), "fields": [
        ("url", N_("Server"), "text"), ("token", N_("Application token"), "password")]},
    "telegram": {"name": "Telegram", "secret": ("token",), "fields": [
        ("token", N_("Bot token (from @BotFather)"), "password"), ("chat_id", N_("Chat ID"), "text")]},
    "discord": {"name": "Discord", "secret": ("url",), "fields": [("url", N_("Webhook URL"), "password")]},
    "slack": {"name": "Slack / Mattermost", "secret": ("url",), "fields": [
        ("url", N_("Incoming webhook URL"), "password")]},
    "pushover": {"name": "Pushover", "secret": ("token",), "fields": [
        ("user", N_("User key"), "text"), ("token", N_("Application token"), "password")]},
    "webhook": {"name": N_("Webhook (JSON)"), "secret": ("token",), "fields": [
        ("url", N_("URL"), "text"), ("token", N_("Bearer token (optional)"), "password")]},
}


def translated_kinds() -> dict:
    """KINDS in the request's language, for the page."""
    def field_type(t):
        if not t.startswith("select:"):
            return t
        return "select:" + ",".join(f"{v}={_(l)}" for v, l in (o.split("=", 1) for o in t[7:].split(",")))
    return {k: {**v, "name": _(v["name"]), "fields": [(key, _(label), field_type(t)) for key, label, t in v["fields"]]}
            for k, v in KINDS.items()}


def check_config(kind, cfg) -> dict:
    """The channel settings, cleaned; raises ValueError saying what's wrong."""
    if kind not in KINDS:
        raise ValueError(_("unknown kind of channel"))
    keys = [f[0] for f in KINDS[kind]["fields"]]
    c = {k: str(cfg.get(k) or "").strip() for k in keys}
    # The email channel is written to msmtp's configuration (System mail), a
    # setting per line; no setting of any channel holds a line break
    bad = next((label for k, label, _t in KINDS[kind]["fields"] if re.search(r"[\x00-\x1f\x7f]", c[k])), None)
    if bad:
        raise ValueError(_("%(field)s can't hold line breaks or other control characters",
                           field=_(bad).split(" (")[0]))
    if kind == "email":
        to = [a.strip() for a in c["to"].split(",") if a.strip()]
        if not to or not all(EMAIL_RE.match(a) for a in to):
            raise ValueError(_("enter the email addresses to send to"))
        c["to"] = ", ".join(to)
        if not HOST_RE.match(c["host"]):
            raise ValueError(_("enter the SMTP server's name"))
        if c["security"] not in ("starttls", "tls", "none"):
            raise ValueError(_("choose the encryption"))
        try:
            port = int(c["port"] or {"starttls": 587, "tls": 465, "none": 25}[c["security"]])
        except ValueError:
            raise ValueError(_("the port is a number"))
        if not 1 <= port <= 65535:
            raise ValueError(_("the port is 1 to 65535"))
        c["port"] = str(port)
        if c["sender"] and not EMAIL_RE.match(c["sender"]):
            raise ValueError(_("the from address isn't an email address"))
        if not c["sender"] and not EMAIL_RE.match(c["username"]):
            raise ValueError(_("enter a from address (the user name isn't an email address)"))
        if c["security"] == "none" and c["password"]:
            raise ValueError(_("a password would be sent unencrypted; choose STARTTLS or TLS"))
    elif kind in ("ntfy", "gotify", "webhook", "discord", "slack"):
        if kind == "ntfy" and not c["url"]:
            c["url"] = "https://ntfy.sh"
        if not URL_RE.match(c["url"]):
            raise ValueError(_("enter the URL, starting with https:// or http://"))
        c["url"] = c["url"].rstrip("/") if kind in ("ntfy", "gotify") else c["url"]
        if kind == "ntfy" and not re.match(r"^[A-Za-z0-9_-]{1,64}$", c["topic"]):
            raise ValueError(_("the topic is letters, digits, - and _"))
        if kind == "gotify" and not c["token"]:
            raise ValueError(_("enter the application token"))
    elif kind == "telegram":
        if not re.match(r"^\d+:[A-Za-z0-9_-]+$", c["token"]):
            raise ValueError(_("enter the bot token, like 123456:ABC-xyz"))
        if not re.match(r"^(-?\d+|@[A-Za-z0-9_]{5,})$", c["chat_id"]):
            raise ValueError(_("the chat ID is a number (or @channelname)"))
    elif kind == "pushover":
        if not re.match(r"^[A-Za-z0-9]{20,40}$", c["user"]) or not re.match(r"^[A-Za-z0-9]{20,40}$", c["token"]):
            raise ValueError(_("enter the user key and application token"))
    return c


def channels(enabled_only=False) -> list:
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM notify_channels" + (" WHERE enabled = 1" if enabled_only else "") +
                            " ORDER BY name").fetchall()
    out = []
    for r in rows:
        ch = dict(r)
        try:
            ch["config"] = json.loads(ch["config"] or "{}")
        except ValueError:
            ch["config"] = {}
        out.append(ch)
    return out


def channel(channel_id):
    return next((c for c in channels() if c["id"] == channel_id), None)


def _post(url, data=None, json_body=None, headers=None):
    """POST and return the reply body; raises RuntimeError with the server's complaint."""
    headers = dict(headers or {})
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif isinstance(data, dict):
        data = urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif isinstance(data, str):
        data = data.encode()
    headers.setdefault("User-Agent", "ThothNAS")
    req = urllib.request.Request(url, data=data or b"", headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.read(65536).decode(errors="replace")
    except urllib.error.HTTPError as e:
        detail = e.read(2000).decode(errors="replace").strip()
        raise RuntimeError(f"the server answered {e.code} {e.reason}" + (f": {detail[:300]}" if detail else ""))
    except urllib.error.URLError as e:
        raise RuntimeError(f"couldn't reach the server: {e.reason}")


def _header(text) -> str:
    """HTTP headers are Latin-1; anything else goes RFC 2047 encoded, which ntfy understands."""
    try:
        text.encode("latin-1")
        return text
    except UnicodeEncodeError:
        return "=?UTF-8?B?" + base64.b64encode(text.encode()).decode() + "?="


def _clip(text, n):
    text = text or ""
    return text if len(text) <= n else text[:n - 15].rstrip() + "\n… (shortened)"


def _send_email(c, title, body, html):
    msg = EmailMessage()
    msg["Subject"] = title
    sender = c.get("sender") or c.get("username")
    msg["From"] = formataddr((f"ThothNAS on {host()}", sender))
    msg["To"] = c["to"]
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1])
    msg["Date"] = datetime.now().astimezone().strftime("%a, %d %b %Y %H:%M:%S %z")
    if html:
        msg.set_content(strip_html(body) or title)
        msg.add_alternative(body, subtype="html")
    else:
        msg.set_content(body or title)
    port = int(c.get("port") or 587)
    ctx = ssl.create_default_context()
    try:
        if c.get("security") == "tls":
            smtp = smtplib.SMTP_SSL(c["host"], port, timeout=TIMEOUT, context=ctx)
        else:
            smtp = smtplib.SMTP(c["host"], port, timeout=TIMEOUT)
        with smtp:
            smtp.ehlo()
            if c.get("security") == "starttls":
                smtp.starttls(context=ctx)
                smtp.ehlo()
            if c.get("username"):
                smtp.login(c["username"], c.get("password") or "")
            smtp.send_message(msg, to_addrs=[a.strip() for a in c["to"].split(",")])
    except smtplib.SMTPAuthenticationError as e:
        raise RuntimeError(f"the server refused the user name or password ({e.smtp_code} "
                           f"{e.smtp_error.decode(errors='replace')[:200]})")
    except smtplib.SMTPException as e:
        raise RuntimeError(f"the mail server refused the message: {e}")
    except ssl.SSLError as e:
        raise RuntimeError(f"encryption failed ({e.reason or e}); check the port and encryption")
    except OSError as e:
        raise RuntimeError(f"couldn't reach {c['host']}:{port}: {e.strerror or e}")


def deliver_to(ch, title, body, level, event, html=False):
    """Send one message to one channel; raises RuntimeError on failure."""
    c, kind = ch["config"], ch["kind"]
    text = strip_html(body) if html else (body or "")
    if kind == "email":
        _send_email(c, title, body, html)
    elif kind == "ntfy":
        headers = {"Title": _header(title), "Priority": {"info": "3", "warning": "4", "error": "5"}[level],
                   "Tags": {"info": "information_source", "warning": "warning", "error": "rotating_light"}[level]}
        if c.get("token"):
            headers["Authorization"] = f"Bearer {c['token']}"
        _post(f"{c['url']}/{c['topic']}", data=_clip(text or title, 4000), headers=headers)
    elif kind == "gotify":
        _post(f"{c['url']}/message", json_body={"title": title, "message": _clip(text or title, 30000),
                                                "priority": {"info": 2, "warning": 5, "error": 8}[level]},
              headers={"X-Gotify-Key": c["token"]})
    elif kind == "telegram":
        _post(f"https://api.telegram.org/bot{c['token']}/sendMessage",
              json_body={"chat_id": c["chat_id"], "text": _clip(f"{title}\n\n{text}".strip(), 4096),
                         "disable_web_page_preview": True})
    elif kind == "discord":
        _post(c["url"], json_body={"content": _clip(f"**{title}**\n{text}".strip(), 2000)})
    elif kind == "slack":
        _post(c["url"], json_body={"text": _clip(f"*{title}*\n{text}".strip(), 3900)})
    elif kind == "pushover":
        _post("https://api.pushover.net/1/messages.json",
              data={"token": c["token"], "user": c["user"], "title": _clip(title, 250),
                    "message": _clip(text or title, 1024), "priority": "1" if level == "error" else "0"})
    elif kind == "webhook":
        headers = {"Authorization": f"Bearer {c['token']}"} if c.get("token") else {}
        _post(c["url"], json_body={"host": host(), "event": event, "level": level, "title": title,
                                   "message": text, "time": int(time.time())}, headers=headers)
    else:
        raise RuntimeError(f"unknown kind of channel {kind}")


def title_for(subject) -> str:
    return f"[{host()}] {subject}"


# --- Sending ---

_wake = threading.Event()
_in_server = False


def _receivers(conn, level):
    return [r["id"] for r in conn.execute("SELECT id, level FROM notify_channels WHERE enabled = 1")
            if _rank(level) >= _rank(r["level"])]


def send(event, subject, body="", level=None, html=False, channel_id=None) -> int:
    """Queue a notification; returns its id, or 0 when that kind is turned off.
    Never raises: a failing notification mustn't break what sent it."""
    try:
        return _send(event, subject, body, level, html, channel_id)
    except Exception as e:
        logger.warning(f"Could not queue a notification: {e}")
        return 0


def _send(event, subject, body, level, html, channel_id):
    if event not in EVENTS and event not in (TEST_EVENT, DIGEST_EVENT):
        event = "other"
    level = level if level in LEVELS else guess_level(subject)
    how = mode(event)
    if how == "off":
        return 0
    subject = " ".join(str(subject or "").split())[:MAX_SUBJECT] or EVENTS.get(event, ("", "Notification"))[1]
    body = str(body or "")[-MAX_BODY:]
    now = int(time.time())
    with get_db() as conn:
        if how == "now" and event not in (TEST_EVENT, DIGEST_EVENT):
            recent = conn.execute("SELECT COUNT(*) FROM notify_messages WHERE event = ? AND ts > ? AND mode = 'now'",
                                  (event, now - 3600)).fetchone()[0]
            if recent >= FLOOD_LIMIT:
                how = "daily"
        cur = conn.execute("INSERT INTO notify_messages (ts, event, level, subject, body, html, mode, run) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (now, event, level, subject, body, 1 if html else 0, how,
                                                               os.environ.get(RUN_ENV)))
        msg_id = cur.lastrowid
        if how == "now":
            targets = [channel_id] if channel_id else _receivers(conn, level)
            conn.executemany("INSERT INTO notify_deliveries (message_id, channel_id, state, next_try) "
                             "VALUES (?, ?, 'pending', ?)", [(msg_id, t, now) for t in targets])
    if how == "now":
        if _in_server:
            _wake.set()
        else:
            deliver_pending(message_id=msg_id)
    return msg_id


def _backoff(attempts) -> int:
    return min(3600, 60 * 3 ** max(0, attempts - 1))


def deliver_pending(message_id=None):
    """Send what's due (or only one message's deliveries)."""
    now = int(time.time())
    q = ("SELECT d.id, d.attempts, d.channel_id, m.event, m.level, m.subject, m.body, m.html "
         "FROM notify_deliveries d JOIN notify_messages m ON m.id = d.message_id "
         "WHERE d.state = 'pending' AND d.next_try <= ?")
    args = [now]
    if message_id:
        q += " AND d.message_id = ?"
        args.append(message_id)
    with get_db() as conn:
        due = [dict(r) for r in conn.execute(q + " ORDER BY d.id LIMIT 50", args)]
    chans = {c["id"]: c for c in channels()}
    for d in due:
        with get_db() as conn:
            # Claimed, so the server and a cron job never both send it
            if not conn.execute("UPDATE notify_deliveries SET state = 'sending', next_try = ? "
                                "WHERE id = ? AND state = 'pending'", (now, d["id"])).rowcount:
                continue
        ch = chans.get(d["channel_id"])
        error = ""
        if not ch:
            state, error = "failed", "the channel was deleted"
        else:
            try:
                deliver_to(ch, title_for(d["subject"]), d["body"], d["level"], d["event"], bool(d["html"]))
                state = "sent"
            except Exception as e:
                error = str(e) or type(e).__name__
                state = "pending" if d["attempts"] + 1 < MAX_ATTEMPTS else "failed"
        attempts = d["attempts"] + (0 if state == "sent" else 1)
        with get_db() as conn:
            conn.execute("UPDATE notify_deliveries SET state = ?, attempts = ?, last_error = ?, next_try = ?, "
                         "sent_at = CASE WHEN ? = 'sent' THEN ? ELSE sent_at END WHERE id = ?",
                         (state, attempts, error[:1000], int(time.time()) + _backoff(attempts), state,
                          int(time.time()), d["id"]))
        if state == "failed" or (state == "pending" and attempts == 1):
            from modules.errors import record
            name = ch["name"] if ch else f"channel {d['channel_id']}"
            what = "Couldn't send a notification" + (", will try again" if state == "pending" else "")
            record("notify", f"{what} to {name}", error, f"{d['subject']}\n\n{strip_html(d['body'])[:4000]}")


def retry(message_id=None):
    """Try failed deliveries again (of one message, or all)."""
    with get_db() as conn:
        conn.execute("UPDATE notify_deliveries SET state = 'pending', next_try = 0, attempts = 0 "
                     "WHERE state = 'failed'" + (" AND message_id = ?" if message_id else ""),
                     (message_id,) if message_id else ())
    _wake.set()


def discard(message_id=None) -> int:
    """Stop sending what's waiting or failed (of one message, or all) and drop
    what's held for a summary, so a backlog isn't all sent at once when a
    broken channel works again. History keeps them, marked discarded.
    Returns how many notifications that was."""
    by_msg, by_id, args = ("", "", ()) if not message_id else (" AND message_id = ?", " AND id = ?", (message_id,))
    with get_db() as conn:
        # What's being sent right now ('sending') is left to finish
        n = conn.execute("SELECT COUNT(DISTINCT message_id) FROM notify_deliveries "
                         "WHERE state IN ('pending', 'failed')" + by_msg, args).fetchone()[0]
        conn.execute("UPDATE notify_deliveries SET state = 'discarded' WHERE state IN ('pending', 'failed')"
                     + by_msg, args)
        n += conn.execute("UPDATE notify_messages SET digest_id = ? WHERE mode IN ('daily', 'weekly') "
                          "AND digest_id IS NULL" + by_id, (DISCARDED, *args)).rowcount
    return n


# --- Lasting problems ---

def alert(key, event, problem=None, ok_subject="", ok_body=""):
    """problem is None when all is well, or (level, subject, body). Sends when
    a problem starts or gets worse, again every repeat_hours while it lasts,
    and ok_subject once it's gone."""
    now = int(time.time())
    with get_db() as conn:
        prev = conn.execute("SELECT * FROM notify_state WHERE key = ?", (key,)).fetchone()
    if problem is None:
        if prev:
            with get_db() as conn:
                conn.execute("DELETE FROM notify_state WHERE key = ?", (key,))
            if ok_subject:
                send(event, ok_subject, ok_body, level="info")
        return
    level, subject, body = problem
    repeat = int(settings()["repeat_hours"] or 0) * 3600
    if not prev or _rank(level) > _rank(prev["level"]):
        send(event, subject, body, level=level)
        sent = now
    elif repeat and now - prev["last_sent"] >= repeat:
        send(event, "Still: " + subject, body, level=level)
        sent = now
    else:
        # The same problem, perhaps reworded (a percentage that moved) or
        # less serious: remember it quietly, so getting worse again is news
        sent = prev["last_sent"]
    with get_db() as conn:
        conn.execute("INSERT INTO notify_state (key, level, subject, since, last_sent) VALUES (?, ?, ?, ?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET level = excluded.level, subject = excluded.subject, "
                     "last_sent = excluded.last_sent", (key, level, subject, now, sent))


def forget_alerts(prefix):
    """Drop the remembered problems under a key prefix (say, after a check is turned off)."""
    with get_db() as conn:
        conn.execute("DELETE FROM notify_state WHERE key LIKE ?", (prefix + "%",))


# --- Summaries ---

def _digest(how, label):
    with get_db() as conn:
        held = [dict(r) for r in conn.execute(
            "SELECT * FROM notify_messages WHERE mode = ? AND digest_id IS NULL ORDER BY id", (how,))]
        chans = [dict(r) for r in conn.execute("SELECT id, level FROM notify_channels WHERE enabled = 1")]
    if not held:
        return
    # One summary per minimum level, so a channel only sees what it would have been sent
    by_level = {}
    for ch in chans:
        by_level.setdefault(ch["level"] if ch["level"] in LEVELS else "info", []).append(ch["id"])
    digest_ids = []
    for min_level, targets in sorted(by_level.items()):
        items = [m for m in held if _rank(m["level"]) >= _rank(min_level)]
        if not items:
            continue
        worst = max((m["level"] for m in items), key=_rank)
        lines = []
        for m in items:
            when = datetime.fromtimestamp(m["ts"]).strftime("%a %H:%M" if how == "weekly" else "%H:%M")
            mark = {"error": "[error] ", "warning": "[warning] "}.get(m["level"], "")
            text = strip_html(m["body"]) if m["html"] else m["body"]
            lines.append(f"{when}  {mark}{m['subject']}")
            if text.strip():
                lines += ["    " + ln for ln in _clip(text.strip(), 1500).splitlines()]
            lines.append("")
        n = len(items)
        subject = f"{label}: {n} notification{'s' if n != 1 else ''}" + (" (some need attention)" if worst != "info" else "")
        digest_ids.append(_send_to(subject, "\n".join(lines), worst, targets))
    with get_db() as conn:
        conn.executemany("UPDATE notify_messages SET digest_id = ? WHERE id = ?",
                         [(digest_ids[0] if digest_ids else -1, m["id"]) for m in held])


def _send_to(subject, body, level, targets) -> int:
    now = int(time.time())
    with get_db() as conn:
        msg_id = conn.execute("INSERT INTO notify_messages (ts, event, level, subject, body, html, mode) "
                              "VALUES (?, ?, ?, ?, ?, 0, 'now')", (now, DIGEST_EVENT, level, subject, body)).lastrowid
        conn.executemany("INSERT INTO notify_deliveries (message_id, channel_id, state, next_try) "
                         "VALUES (?, ?, 'pending', ?)", [(msg_id, t, now) for t in targets])
    _wake.set()
    return msg_id


def _digests_due():
    s = settings()
    now = datetime.now()
    today = now.strftime("%Y-%m-%d")
    try:
        hour, day = int(s["daily_hour"]), int(s["weekly_day"])
    except ValueError:
        hour, day = 8, 0
    if now.hour < hour:
        return
    if get_settings(PREFIX).get("last_daily") != today:
        set_setting(PREFIX + "last_daily", today)
        _digest("daily", f"Daily summary for {now:%A %d %B}")
    if now.weekday() == day and get_settings(PREFIX).get("last_weekly") != today:
        set_setting(PREFIX + "last_weekly", today)
        _digest("weekly", f"Weekly summary to {now:%A %d %B}")


def send_summary_now(how):
    """The summary as it stands, without waiting for its time (from the page)."""
    _digest(how, ("Daily" if how == "daily" else "Weekly") + " summary so far")


# --- Messages from programs that don't run as root (bin/tn-notify) ---

def allow(user):
    """Let a system user (say, nut) send notifications through the spool."""
    if subprocess.run(["getent", "group", SPOOL_GROUP], capture_output=True).returncode:
        subprocess.run(["groupadd", "--system", SPOOL_GROUP], capture_output=True)
    if subprocess.run(["getent", "passwd", user], capture_output=True).returncode == 0:
        subprocess.run(["usermod", "-aG", SPOOL_GROUP, user], capture_output=True)
    _spool_dir()


def _spool_dir():
    """Group members can drop files in but not read or remove each other's."""
    import grp
    os.makedirs(SPOOL_DIR, exist_ok=True)
    try:
        os.chown(SPOOL_DIR, 0, grp.getgrnam(SPOOL_GROUP).gr_gid)
        os.chmod(SPOOL_DIR, 0o1730)
    except KeyError:
        os.chmod(SPOOL_DIR, 0o700)


def read_spool():
    try:
        names = sorted(os.listdir(SPOOL_DIR))
    except OSError:
        return
    for name in names:
        path = os.path.join(SPOOL_DIR, name)
        if not name.endswith(".json"):
            # Still being written, or not ours; tidy up only when old
            try:
                if time.time() - os.lstat(path).st_mtime > 3600:
                    os.remove(path)
            except OSError:
                pass
            continue
        try:
            st = os.lstat(path)
            with open(path, errors="replace") as f:
                data = json.loads(f.read(SPOOL_MAX)) if st.st_size <= SPOOL_MAX else {}
        except (OSError, ValueError):
            data = {}
        try:
            os.remove(path)
        except OSError:
            pass
        if isinstance(data, dict) and data.get("subject"):
            send(str(data.get("event") or "other"), str(data["subject"]), str(data.get("body") or ""),
                 level=data.get("level"), html=bool(data.get("html")))


# --- The server's thread ---

# name -> {"fn", "every", "last"}
CHECKS = {}
# One check at a time, so "Check now" and the thread never both send the same alert
_check_lock = threading.Lock()


def register_check(name, fn, every):
    """fn() runs in the notification thread every `every` seconds."""
    CHECKS[name] = {"fn": fn, "every": every, "last": 0}


def run_check(name) -> str:
    """Run one registered check now; returns its error, or ""."""
    c = CHECKS[name]
    with _check_lock:
        c["last"] = time.time()
        try:
            c["fn"]()
            return ""
        except Exception as e:
            logger.exception(f"notification check {name} failed")
            return f"{type(e).__name__}: {e}"


def _prune():
    cutoff = int(time.time()) - KEEP_DAYS * 86400
    with get_db() as conn:
        conn.execute("DELETE FROM notify_messages WHERE (ts < ? OR id <= (SELECT MAX(id) FROM notify_messages) - ?) "
                     "AND NOT (mode IN ('daily', 'weekly') AND digest_id IS NULL)", (cutoff, KEEP_MESSAGES))
        conn.execute("DELETE FROM notify_deliveries WHERE message_id NOT IN (SELECT id FROM notify_messages)")


def _run():
    with get_db() as conn:
        # Interrupted mid-send by a restart
        conn.execute("UPDATE notify_deliveries SET state = 'pending' WHERE state = 'sending'")
    last_prune = 0
    while True:
        for name, step in (("spool", read_spool), ("send", deliver_pending), ("summaries", _digests_due)):
            try:
                step()
            except Exception:
                logger.exception(f"notifications: {name} failed")
        for name, c in CHECKS.items():
            if time.time() - c["last"] >= c["every"]:
                run_check(name)
        if time.time() - last_prune > 3600:
            last_prune = time.time()
            try:
                _prune()
            except Exception:
                logger.exception("notifications: prune failed")
        _wake.wait(15)
        _wake.clear()


def start():
    global _in_server
    if _in_server:
        return
    _in_server = True
    try:
        _spool_dir()
    except OSError as e:
        logger.warning(f"notification spool: {e}")
    threading.Thread(target=_run, name="notify", daemon=True).start()
