"""مسارات بيانات التطبيق (خزنة المفاتيح، الإعدادات، السجلات)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_FOLDER_NAME = "SecureVault"
ENV_DATA_DIR = "SECUREVAULT_HOME"

KEYSTORE_FILENAME = "keystore.json"
PUBLIC_KEYS_FILENAME = "public_keys.json"
SETTINGS_FILENAME = "settings.json"
LOG_FILENAME = "audit.log"


def default_data_dir() -> Path:
    """مجلد بيانات المستخدم: يمكن تجاوزه بمتغير البيئة SECUREVAULT_HOME (مفيد للاختبارات)."""
    override = os.environ.get(ENV_DATA_DIR)
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Roaming"
        return root / APP_FOLDER_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_FOLDER_NAME
    base = os.environ.get("XDG_DATA_HOME")
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / APP_FOLDER_NAME


def ensure_data_dir(path: Path) -> Path:
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    return path


def keystore_path(data_dir: Path) -> Path:
    return Path(data_dir) / KEYSTORE_FILENAME


def public_keys_path(data_dir: Path) -> Path:
    return Path(data_dir) / PUBLIC_KEYS_FILENAME


def settings_path(data_dir: Path) -> Path:
    return Path(data_dir) / SETTINGS_FILENAME


def log_path(data_dir: Path) -> Path:
    return Path(data_dir) / LOG_FILENAME
