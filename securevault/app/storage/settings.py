"""حفظ إعدادات التطبيق (المظهر، معاملات Argon2id الافتراضية) في ملف JSON."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from ..core.errors import ValidationError
from ..core.kdf import DEFAULT_ARGON2_PARAMS, Argon2Params
from .paths import SETTINGS_FILENAME

SETTINGS_FORMAT = 1
THEMES = ("light", "dark")


@dataclass
class AppSettings:
    theme: str = "light"
    argon_memory_kib: int = DEFAULT_ARGON2_PARAMS.memory_kib
    argon_iterations: int = DEFAULT_ARGON2_PARAMS.iterations
    argon_parallelism: int = DEFAULT_ARGON2_PARAMS.parallelism

    def argon_params(self) -> Argon2Params:
        """معاملات Argon2id صالحة للاستخدام (تعود للافتراضي عند أي قيمة غير صالحة)."""
        try:
            params = Argon2Params(
                memory_kib=int(self.argon_memory_kib),
                iterations=int(self.argon_iterations),
                parallelism=int(self.argon_parallelism),
            )
            params.validate()
            return params
        except (ValidationError, TypeError, ValueError):
            return DEFAULT_ARGON2_PARAMS

    def set_argon_params(self, params: Argon2Params) -> None:
        params.validate()
        self.argon_memory_kib = params.memory_kib
        self.argon_iterations = params.iterations
        self.argon_parallelism = params.parallelism


class SettingsStore:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / SETTINGS_FILENAME
        self._settings = self._read()

    def _read(self) -> AppSettings:
        defaults = AppSettings()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return defaults
        if not isinstance(raw, dict):
            return defaults
        settings = AppSettings()
        theme = raw.get("theme", "light")
        if theme in THEMES:
            settings.theme = theme
        for attr in ("argon_memory_kib", "argon_iterations", "argon_parallelism"):
            value = raw.get(attr)
            if isinstance(value, int):
                setattr(settings, attr, value)
        # التحقق من صحة المعاملات وإلا نعود للافتراضي
        if settings.argon_params() != Argon2Params(
            settings.argon_memory_kib, settings.argon_iterations, settings.argon_parallelism
        ):
            settings.set_argon_params(DEFAULT_ARGON2_PARAMS)
        return settings

    @property
    def settings(self) -> AppSettings:
        return self._settings

    def reload(self) -> AppSettings:
        self._settings = self._read()
        return self._settings

    def save(self, settings: AppSettings | None = None) -> None:
        if settings is not None:
            self._settings = settings
        payload = {"format": SETTINGS_FORMAT, **asdict(self._settings)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def update_theme(self, theme: str) -> None:
        if theme not in THEMES:
            raise ValueError(f"الثيم ({theme}) غير معروف.")
        self._settings.theme = theme
        self.save()
