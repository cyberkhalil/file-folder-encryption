"""حقل كلمة مرور مع زر إظهار/إخفاء ومؤشر لقوة كلمة المرور."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton, QVBoxLayout, QWidget

from ..helpers import repolish


def password_strength(password: str) -> tuple[int, str]:
    """يعيد (النسبة 0..100، التصنيف: weak/fair/good/strong)."""
    if not password:
        return 0, "weak"
    score = 0
    length = len(password)
    if length >= 8:
        score += 25
    if length >= 12:
        score += 15
    if length >= 16:
        score += 10
    has_lower = any(ch.islower() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_symbol = any(not ch.isalnum() for ch in password)
    if has_lower and has_upper:
        score += 20
    elif has_lower or has_upper:
        score += 10
    if has_digit:
        score += 15
    if has_symbol:
        score += 15
    score = min(score, 100)
    if score < 40:
        return score, "weak"
    if score < 65:
        return score, "fair"
    if score < 85:
        return score, "good"
    return score, "strong"


_STRENGTH_LABELS = {
    "weak": "ضعيفة",
    "fair": "متوسطة",
    "good": "جيدة",
    "strong": "قوية",
}


class PasswordField(QWidget):
    """QLineEdit لكلمة المرور + زر إظهار + شريط قوة (اختياري)."""

    textChanged = Signal(str)

    def __init__(
        self,
        placeholder: str = "أدخل كلمة المرور",
        *,
        show_meter: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._show_meter = show_meter
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setPlaceholderText(placeholder)
        self.edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.toggle_button = QPushButton("إظهار")
        self.toggle_button.setProperty("flat", True)
        self.toggle_button.setCheckable(True)
        self.toggle_button.setFixedWidth(68)
        self.toggle_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_button.setToolTip("إظهار أو إخفاء كلمة المرور")
        self.toggle_button.toggled.connect(self._toggle_visibility)
        row.addWidget(self.edit, 1)
        row.addWidget(self.toggle_button, 0)
        layout.addLayout(row)

        self.meter: QProgressBar | None = None
        self.strength_label: QLabel | None = None
        if show_meter:
            meter_row = QHBoxLayout()
            meter_row.setContentsMargins(0, 0, 0, 0)
            meter_row.setSpacing(8)
            self.meter = QProgressBar()
            self.meter.setRange(0, 100)
            self.meter.setTextVisible(False)
            self.meter.setFixedHeight(8)
            self.meter.setProperty("strength", "weak")
            self.strength_label = QLabel("قوة كلمة المرور: —")
            self.strength_label.setProperty("strengthText", True)
            meter_row.addWidget(self.meter, 1)
            meter_row.addWidget(self.strength_label, 0)
            layout.addLayout(meter_row)

        self.edit.textChanged.connect(self._on_text_changed)

    # ------------------------------------------------------------------ واجهة برمجية
    def text(self) -> str:
        return self.edit.text()

    def setText(self, value: str) -> None:
        self.edit.setText(value)

    def clear(self) -> None:
        self.edit.clear()

    def setPlaceholderText(self, text: str) -> None:
        self.edit.setPlaceholderText(text)

    def setFocus(self) -> None:  # noqa: N802 - Qt API
        self.edit.setFocus()

    # ------------------------------------------------------------------ داخلي
    def _toggle_visibility(self, visible: bool) -> None:
        self.edit.setEchoMode(
            QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        )
        self.toggle_button.setText("إخفاء" if visible else "إظهار")

    def _on_text_changed(self, text: str) -> None:
        if self._show_meter and self.meter is not None and self.strength_label is not None:
            score, category = password_strength(text)
            self.meter.setValue(score)
            self.meter.setProperty("strength", category)
            repolish(self.meter)
            self.strength_label.setText(
                "قوة كلمة المرور: —" if not text else f"قوة كلمة المرور: {_STRENGTH_LABELS[category]}"
            )
        self.textChanged.emit(text)
