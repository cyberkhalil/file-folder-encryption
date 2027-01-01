"""أدوات مساعدة صغيرة لعناصر الواجهة (إعادة تنسيق الخصائص، بطاقات، تنبيهات)."""
from __future__ import annotations

from PySide6.QtWidgets import QFrame, QLabel, QWidget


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


def page_header(title: str, subtitle: str = "") -> tuple[QLabel, QLabel]:
    title_label = QLabel(title)
    title_label.setProperty("role", "pageTitle")
    sub_label = QLabel(subtitle)
    sub_label.setProperty("role", "pageSubtitle")
    sub_label.setWordWrap(True)
    sub_label.setVisible(bool(subtitle))
    return title_label, sub_label


def section_title(text: str) -> QLabel:
    label = QLabel(text)
    label.setProperty("role", "sectionTitle")
    return label


def hint_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setProperty("role", "hint")
    label.setWordWrap(True)
    return label
