"""أدوات مساعدة صغيرة لعناصر الواجهة (إعادة تنسيق الخصائص، بطاقات، ترويسة الصفحة، عناوين الأقسام)."""
from __future__ import annotations

import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from .icons import make_icon

_STEP_PATTERN = re.compile(r"^\s*(\d+)\s*[\)\.\-:]\s*(.+)$")


def repolish(widget: QWidget) -> None:
    """يعيد تطبيق ورقة الأنماط بعد تغيير خاصية ديناميكية (مثل badge أو strength)."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def make_card(parent: QWidget | None = None) -> QFrame:
    frame = QFrame(parent)
    frame.setProperty("card", True)
    return frame


def set_label_role(label: QLabel, role: str) -> None:
    label.setProperty("role", role)
    repolish(label)


def set_badge(label: QLabel, kind: str, text: str = "") -> None:
    """يضبط لون/نوع بطاقة النتيجة (ok / error / info / warn) ويخفيها إن كان النص فارغاً."""
    label.setProperty("badge", kind)
    label.setText(text)
    repolish(label)
    label.setVisible(bool(text))


def clear_badge(label: QLabel) -> None:
    label.setText("")
    label.setVisible(False)


class PageHeader(QWidget):
    """ترويسة الصفحة: أيقونة داخل مربع أزرق + العنوان الرئيسي + وصف مختصر."""

    def __init__(self, kind: str, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(12)

        self.icon_label = QLabel()
        self.icon_label.setObjectName("PageIcon")
        self.icon_label.setFixedSize(46, 46)
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_label.setPixmap(make_icon(kind, "#ffffff").pixmap(24, 24))

        text_column = QVBoxLayout()
        text_column.setContentsMargins(0, 0, 0, 0)
        text_column.setSpacing(3)
        self.title_label = QLabel(title)
        self.title_label.setProperty("role", "pageTitle")
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setProperty("role", "pageSubtitle")
        self.subtitle_label.setWordWrap(True)
        self.subtitle_label.setVisible(bool(subtitle))
        text_column.addWidget(self.title_label)
        text_column.addWidget(self.subtitle_label)

        layout.addWidget(self.icon_label, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(text_column, 1)


def page_header(title: str, subtitle: str = "") -> tuple[QLabel, QLabel]:
    """نسخة مبسطة (بدون أيقونة) تعيد عنوان الصفحة ووصفها."""
    title_label = QLabel(title)
    title_label.setProperty("role", "pageTitle")
    sub_label = QLabel(subtitle)
    sub_label.setProperty("role", "pageSubtitle")
    sub_label.setWordWrap(True)
    sub_label.setVisible(bool(subtitle))
    return title_label, sub_label


def section_title(text: str) -> QWidget:
    """عنوان قسم داخل بطاقة؛ إن بدأ برقم (مثل «1) ...») يُعرض داخل شارة دائرية."""
    match = _STEP_PATTERN.match(text)
    if not match:
        label = QLabel(text)
        label.setProperty("role", "sectionTitle")
        return label

    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)

    chip = QLabel(match.group(1))
    chip.setObjectName("StepChip")
    chip.setFixedSize(22, 22)
    chip.setAlignment(Qt.AlignmentFlag.AlignCenter)

    label = QLabel(match.group(2))
    label.setProperty("role", "sectionTitle")
    label.setWordWrap(True)

    layout.addWidget(chip, 0, Qt.AlignmentFlag.AlignVCenter)
    layout.addWidget(label, 1)
    return row


def field_label(text: str) -> QLabel:
    """تسمية حقل نموذج (مثل «مجلد المخرجات:»)."""
    label = QLabel(text)
    label.setProperty("role", "fieldLabel")
    return label


def hint_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setProperty("role", "hint")
    label.setWordWrap(True)
    return label
