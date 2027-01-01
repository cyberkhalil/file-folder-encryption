"""تحميل أوراق أنماط QSS للثيمين الفاتح والداكن."""
from __future__ import annotations

from pathlib import Path

THEME_DIR = Path(__file__).resolve().parent / "theme"
THEMES = ("light", "dark")


def load_stylesheet(theme: str) -> str:
    name = theme if theme in THEMES else "light"
    path = THEME_DIR / f"{name}.qss"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""
