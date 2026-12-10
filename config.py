#!/usr/bin/env python3
"""Configuration management for ThothNAS"""

import os
import configparser
import secrets
import logging
from dataclasses import dataclass, field
from typing import Optional
from pathlib import Path

CONFIG_FILE = "/etc/thothnas.conf"
SECRET_FILE = "/etc/thothnas.secret"
DB_FILE = "/etc/thothnas.db"
ANSIBLE_DIR = "/opt/thothnas/ansible"
LOG_FILE = "/var/log/thothnas.log"
ALLOWED_GROUP = "thothnas"

logger = logging.getLogger(__name__)


@dataclass
class AppConfig:
    host: str = "0.0.0.0"
    # Interface names separated by spaces; when set, used instead of host
    interfaces: str = ""
    port: int = 5000
    basepath: str = ""
    use_https: bool = False
    ssl_cert: Optional[str] = None
    ssl_key: Optional[str] = None
    secret_key: str = ""
    db_file: str = DB_FILE
    ansible_dir: str = ANSIBLE_DIR
    allowed_group: str = ALLOWED_GROUP
    # Whether people outside allowed_group may sign in (to their own things)
    user_logins: bool = False
    hmac_validity: int = 60
    # Minutes without a request before a login ends
    session_timeout: int = 60
    # Addresses or networks (spaces between) of reverse proxies of the owner's
    # own whose X-Forwarded-Host is believed; loopback and ThothNAS's proxy always are
    trusted_proxies: str = ""


def load_config() -> AppConfig:
    cfg = configparser.ConfigParser()
    cfg["server"] = {
        "host": "0.0.0.0",
        "interfaces": "",
        "port": "5000",
        "basepath": "",
        "use_https": "false",
        "ssl_cert": "",
        "ssl_key": "",
        "allowed_group": ALLOWED_GROUP,
        "user_logins": "false",
        "hmac_validity": "60",
        "session_timeout": "60",
        "trusted_proxies": "",
    }
    try:
        cfg.read(CONFIG_FILE)
    except Exception as e:
        logger.error(f"Failed to read config: {e}")

    srv = cfg["server"]
    secret_key = _load_or_create_secret()

    return AppConfig(
        host=srv.get("host", "0.0.0.0"),
        interfaces=" ".join(srv.get("interfaces", "").split()),
        port=srv.getint("port", 5000),
        basepath=srv.get("basepath", "").strip().rstrip("/"),
        use_https=srv.getboolean("use_https", False),
        ssl_cert=srv.get("ssl_cert") or None,
        ssl_key=srv.get("ssl_key") or None,
        secret_key=secret_key,
        db_file=srv.get("db_file", DB_FILE),
        ansible_dir=srv.get("ansible_dir", ANSIBLE_DIR),
        allowed_group=srv.get("allowed_group", ALLOWED_GROUP),
        user_logins=srv.getboolean("user_logins", False),
        hmac_validity=srv.getint("hmac_validity", 60),
        session_timeout=srv.getint("session_timeout", 60),
        trusted_proxies=" ".join(srv.get("trusted_proxies", "").split()),
    )


def _load_or_create_secret() -> str:
    try:
        if os.path.exists(SECRET_FILE):
            with open(SECRET_FILE, "rb") as f:
                secret = f.read().strip()
                if len(secret) >= 32:
                    return secret.decode("utf-8")
        # Generate a new secret
        secret = secrets.token_urlsafe(64)
        # Root-only before the secret is in it, never readable for a moment;
        # fchmod too, for a file already there (too short) with other modes
        fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            os.fchmod(fd, 0o600)
            f.write(secret)
        return secret
    except Exception as e:
        logger.error(f"Failed to load/create secret: {e}")
        return secrets.token_urlsafe(64)


def save_config(updates: dict) -> bool:
    cfg = configparser.ConfigParser()
    try:
        cfg.read(CONFIG_FILE)
    except Exception:
        pass
    if "server" not in cfg:
        cfg["server"] = {}
    for k, v in updates.items():
        cfg["server"][k] = str(v)
    try:
        os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
        with open(CONFIG_FILE, "w") as f:
            cfg.write(f)
        return True
    except Exception as e:
        logger.error(f"Failed to save config: {e}")
        return False
