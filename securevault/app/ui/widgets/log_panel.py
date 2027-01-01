"""لوحة سجل العمليات (خط زمني ملوّن قابل للطي يعرض نتائج العمليات)."""
from __future__ import annotations

import html
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QTextEdit, QVBoxLayout, QWidget

_KIND_STYLE = {
    "info": ("#64748b", "•"),
    "success": ("#16a34a", "✓"),
    "error": ("#dc2626", "✗"),
    "warn": ("#d97706", "!"),
}


class LogPanel(QFrame):
    """يعرض سجل العمليات مع الوقت ونوع الرسالة، ويمكن طيّه لتحرير مساحة الصفحات."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("LogPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 8)
        layout.setSpacing(6)

        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(8)
        title = QLabel("سجل العمليات")
        title.setProperty("role", "sectionTitle")
        self.count_label = QLabel("0")
        self.count_label.setObjectName("LogCount")
        self.count_label.setVisible(False)
        self.clear_button = QPushButton("مسح السجل")
        self.clear_button.setProperty("flat", True)
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.setEnabled(False)
        self.clear_button.clicked.connect(self.clear)
        self.toggle_button = QPushButton("عرض السجل")
        self.toggle_button.setProperty("flat", True)
        self.toggle_button.setCheckable(True)
        self.toggle_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_button.setToolTip("إظهار أو إخفاء تفاصيل سجل العمليات")
        self.toggle_button.toggled.connect(self._on_toggle)
        header.addWidget(title)
        header.addWidget(self.count_label)
        header.addStretch(1)
        header.addWidget(self.clear_button)
        header.addWidget(self.toggle_button)
        layout.addLayout(header)

        self.text = QTextEdit()
        self.text.setObjectName("LogText")
        self.text.setReadOnly(True)
        self.text.setMinimumHeight(64)
        self.text.setMaximumHeight(92)
        self.text.setAcceptRichText(True)
        self.text.setVisible(False)
        layout.addWidget(self.text)

        self._last_kind = "info"
        self._count = 0

    # ------------------------------------------------------------------ الطي والعرض
    def is_expanded(self) -> bool:
        return self.toggle_button.isChecked()

    def set_expanded(self, expanded: bool) -> None:
        self.toggle_button.setChecked(bool(expanded))

    def _on_toggle(self, checked: bool) -> None:
        self.text.setVisible(checked)
        self.toggle_button.setText("إخفاء السجل" if checked else "عرض السجل")

    # ------------------------------------------------------------------ المحتوى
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
        self._count += 1
        self.count_label.setText(str(self._count))
        self.count_label.setVisible(True)
        self.clear_button.setEnabled(True)

    def clear(self) -> None:
        self.text.clear()
        self._count = 0
        self.count_label.setVisible(False)
        self.clear_button.setEnabled(False)
