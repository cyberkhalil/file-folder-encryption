"""لوحة سجل العمليات (خط زمني ملوّن لنتائج العمليات)."""
from __future__ import annotations

import html
from datetime import datetime

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QTextEdit, QVBoxLayout, QWidget

_KIND_STYLE = {
    "info": ("#64748b", "•"),
    "success": ("#16a34a", "✓"),
    "error": ("#dc2626", "✗"),
    "warn": ("#d97706", "!"),
}


class LogPanel(QFrame):
    """يعرض سجل العمليات مع الوقت ونوع الرسالة."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("LogPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 10)
        layout.setSpacing(6)

        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        title = QLabel("سجل العمليات")
        title.setProperty("role", "sectionTitle")
        clear_button = QPushButton("مسح السجل")
        clear_button.setProperty("flat", True)
        clear_button.setCursor(clear_button.cursor())
        clear_button.clicked.connect(self.clear)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(clear_button)
        layout.addLayout(header)

        self.text = QTextEdit()
        self.text.setObjectName("LogText")
        self.text.setReadOnly(True)
        self.text.setMinimumHeight(72)
        self.text.setMaximumHeight(130)
        self.text.setAcceptRichText(True)
        layout.addWidget(self.text)

        self._last_kind = "info"

    def add(self, message: str, kind: str = "info") -> None:
        color, prefix = _KIND_STYLE.get(kind, _KIND_STYLE["info"])
        stamp = datetime.now().strftime("%H:%M:%S")
        safe = html.escape(str(message)).replace("\n", "<br>")
        line = (
            f'<span style="color:#7c8aa0">[{stamp}]</span> '
            f'<span style="color:{color}">{prefix} {safe}</span>'
        )
        self.text.append(line)
        self.text.moveCursor(self.text.textCursor().MoveOperation.End)
        self._last_kind = kind

    def clear(self) -> None:
        self.text.clear()
