"""أساس مشترك لصفحات الواجهة + دوال مساعدة لفتح المجلدات."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QScrollArea, QVBoxLayout, QWidget


class BasePage(QWidget):
    """صفحة قابلة للتمرير مع دالة refresh تُستدعى عند تغيّر حالة المفاتيح/الخزنة."""

    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.win = win
        self.ctx = win.ctx
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(self.scroll)
        self.content = QWidget()
        self.scroll.setWidget(self.content)
        self.body = QVBoxLayout(self.content)
        self.body.setContentsMargins(6, 6, 6, 6)
        self.body.setSpacing(12)

    def add_footer_stretch(self) -> None:
        self.body.addStretch(1)

    def refresh(self) -> None:  # pragma: no cover - تُعاد كتابتها في الصفحات
        """تُستدعى عند تغيّر حالة الخزنة أو المفاتيح."""


def open_folder(path: str | Path) -> bool:
    """يفتح مجلداً في مستكشف الملفات الافتراضي للنظام."""
    target = Path(path)
    if target.is_file():
        target = target.parent
    if not target.exists():
        return False
    return QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))
