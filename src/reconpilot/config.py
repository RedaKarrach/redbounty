"""Filesystem locations for local state. Nothing here touches the network."""

from __future__ import annotations

import os
from pathlib import Path

HOME_ENV = "RECONPILOT_HOME"
DB_ENV = "RECONPILOT_DB"


def home_dir() -> Path:
    """Directory holding the database, logs and raw tool output."""
    override = os.environ.get(HOME_ENV)
    return Path(override).expanduser() if override else Path.home() / ".reconpilot"


def default_db_path() -> Path:
    return home_dir() / "reconpilot.db"


def log_path() -> Path:
    return home_dir() / "reconpilot.log"
