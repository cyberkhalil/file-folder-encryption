"""سياق التطبيق: تجميع الخدمات والمسارات المشتركة بين الواجهة والطبقات الأخرى."""
from __future__ import annotations

from pathlib import Path

from .services.file_service import FileService
from .services.folder_service import FolderService
from .services.key_service import KeyService
from .services.sign_service import SignService
from .storage.keystore import KeyStore
from .storage.logger import setup_logger
from .storage.paths import (
    default_data_dir,
    ensure_data_dir,
    keystore_path,
    public_keys_path,
)
from .storage.public_keys import PublicKeyStore
from .storage.settings import SettingsStore


class AppContext:
    """يملك نسخة واحدة من كل خدمة ويوفرها لصفحات الواجهة."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        self.data_dir: Path = ensure_data_dir(Path(data_dir) if data_dir else default_data_dir())
        self.logger = setup_logger(self.data_dir)
        self.settings_store = SettingsStore(self.data_dir)
        self.keystore = KeyStore(keystore_path(self.data_dir))
        self.public_store = PublicKeyStore(public_keys_path(self.data_dir))
        self.key_service = KeyService(self.keystore, self.public_store)
        self.file_service = FileService()
        self.folder_service = FolderService(self.file_service)
        self.sign_service = SignService()
