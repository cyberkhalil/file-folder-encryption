"""أيقونات متجهية مرسومة برمجياً (QPainter) للشريط الجانبي وشعار التطبيق.

استخدامها يضمن مظهراً موحداً وحاداً على مختلف درجات دقة الشاشة دون ملفات صور خارجية.
"""
from __future__ import annotations

import math
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QBrush,
    QColor,
    QIcon,
    QImage,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)

NAV_ICON_IDLE = "#a9bad6"
NAV_ICON_ACTIVE = "#ffffff"

_ASSET_DIR = Path(__file__).resolve().parent / "assets"
_EMBLEM_FILE = _ASSET_DIR / "logo_emblem.png"
_EMBLEM_CACHE: QImage | None = None
_EMBLEM_TRIED = False

_VIEW = 24.0  # مساحة الإحداثيات المنطقية للأيقونة
_LINE = 1.9  # سماكة الخط الافتراضية داخل مساحة 24×24

_ICON_CACHE: dict[tuple[str, str], QIcon] = {}
_PIXMAP_CACHE: dict[tuple[str, str, int, float], QPixmap] = {}


# ============================================================================ الرسم
def _stroke_pen(color: str, width: float = _LINE) -> QPen:
    return QPen(
        QColor(color),
        width,
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )


def _draw_lock(painter: QPainter, color: str, *, open_shackle: bool = False, width: float = _LINE) -> None:
    pen = _stroke_pen(color, width)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    # جسم القفل
    painter.drawRoundedRect(QRectF(5.0, 10.6, 14.0, 9.4), 2.2, 2.2)
    # القوس
    shackle = QPainterPath()
    shackle.moveTo(8.0, 10.6)
    shackle.lineTo(8.0, 8.2)
    if open_shackle:
        shackle.arcTo(QRectF(8.0, 3.8, 8.0, 8.4), 180.0, -150.0)
    else:
        shackle.arcTo(QRectF(8.0, 3.8, 8.0, 8.4), 180.0, -180.0)
        shackle.lineTo(16.0, 10.6)
    painter.drawPath(shackle)
    # ثقب المفتاح
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QBrush(QColor(color)))
    painter.drawEllipse(QPointF(12.0, 15.0), 1.3, 1.3)
    painter.setPen(pen)
    painter.drawLine(QPointF(12.0, 15.4), QPointF(12.0, 17.3))


def _draw_folder(painter: QPainter, color: str) -> None:
    painter.setPen(_stroke_pen(color))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(3.2, 7.2)
    path.quadTo(3.2, 5.2, 5.2, 5.2)
    path.lineTo(9.2, 5.2)
    path.lineTo(11.2, 7.4)
    path.lineTo(18.8, 7.4)
    path.quadTo(20.8, 7.4, 20.8, 9.4)
    path.lineTo(20.8, 17.4)
    path.quadTo(20.8, 19.4, 18.8, 19.4)
    path.lineTo(5.2, 19.4)
    path.quadTo(3.2, 19.4, 3.2, 17.4)
    path.closeSubpath()
    painter.drawPath(path)


def _draw_key(painter: QPainter, color: str) -> None:
    painter.setPen(_stroke_pen(color))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawEllipse(QPointF(8.2, 8.2), 4.1, 4.1)
    painter.drawLine(QPointF(11.2, 11.2), QPointF(20.2, 20.2))
    painter.drawLine(QPointF(16.4, 16.4), QPointF(18.9, 13.9))
    painter.drawLine(QPointF(18.7, 18.7), QPointF(20.6, 16.8))


def _draw_shield_check(painter: QPainter, color: str) -> None:
    pen = _stroke_pen(color)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    shield = QPainterPath()
    shield.moveTo(12.0, 3.0)
    shield.lineTo(19.6, 5.8)
    shield.lineTo(19.6, 11.6)
    shield.cubicTo(19.6, 16.3, 16.4, 19.5, 12.0, 21.0)
    shield.cubicTo(7.6, 19.5, 4.4, 16.3, 4.4, 11.6)
    shield.lineTo(4.4, 5.8)
    shield.closeSubpath()
    painter.drawPath(shield)
    check = QPainterPath()
    check.moveTo(8.4, 12.0)
    check.lineTo(11.0, 14.6)
    check.lineTo(15.7, 9.6)
    painter.drawPath(check)


def _draw_sliders(painter: QPainter, color: str) -> None:
    pen = _stroke_pen(color)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    for y in (7.0, 12.0, 17.0):
        painter.drawLine(QPointF(4.0, y), QPointF(20.0, y))
    for x, y in ((9.0, 7.0), (15.0, 12.0), (8.0, 17.0)):
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(QColor(color)))
        painter.drawEllipse(QPointF(x, y), 2.2, 2.2)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)


def _draw_tray(painter: QPainter, color: str, width: float = _LINE) -> None:
    painter.setPen(_stroke_pen(color, width))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    tray = QPainterPath()
    tray.moveTo(4.5, 14.6)
    tray.lineTo(4.5, 18.2)
    tray.quadTo(4.5, 20.0, 6.3, 20.0)
    tray.lineTo(17.7, 20.0)
    tray.quadTo(19.5, 20.0, 19.5, 18.2)
    tray.lineTo(19.5, 14.6)
    painter.drawPath(tray)


def _draw_upload(painter: QPainter, color: str) -> None:
    _draw_tray(painter, color)
    painter.setPen(_stroke_pen(color))
    painter.drawLine(QPointF(12.0, 3.6), QPointF(12.0, 15.0))
    arrow = QPainterPath()
    arrow.moveTo(8.0, 7.4)
    arrow.lineTo(12.0, 3.4)
    arrow.lineTo(16.0, 7.4)
    painter.drawPath(arrow)


def _draw_download(painter: QPainter, color: str) -> None:
    _draw_tray(painter, color)
    painter.setPen(_stroke_pen(color))
    painter.drawLine(QPointF(12.0, 3.6), QPointF(12.0, 15.0))
    arrow = QPainterPath()
    arrow.moveTo(8.0, 11.2)
    arrow.lineTo(12.0, 15.2)
    arrow.lineTo(16.0, 11.2)
    painter.drawPath(arrow)


def _draw_file(painter: QPainter, color: str) -> None:
    painter.setPen(_stroke_pen(color))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    page = QPainterPath()
    page.moveTo(6.4, 3.4)
    page.lineTo(13.4, 3.4)
    page.lineTo(18.6, 8.6)
    page.lineTo(18.6, 20.6)
    page.lineTo(6.4, 20.6)
    page.closeSubpath()
    painter.drawPath(page)
    fold = QPainterPath()
    fold.moveTo(13.4, 3.4)
    fold.lineTo(13.4, 8.6)
    fold.lineTo(18.6, 8.6)
    painter.drawPath(fold)
    painter.drawLine(QPointF(9.4, 13.4), QPointF(15.6, 13.4))
    painter.drawLine(QPointF(9.4, 16.6), QPointF(15.6, 16.6))


def _draw_check_circle(painter: QPainter, color: str) -> None:
    painter.setPen(_stroke_pen(color))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawEllipse(QPointF(12.0, 12.0), 8.6, 8.6)
    check = QPainterPath()
    check.moveTo(8.2, 12.3)
    check.lineTo(10.9, 15.0)
    check.lineTo(15.9, 9.4)
    painter.drawPath(check)


def _draw_moon(painter: QPainter, color: str) -> None:
    outer = QPainterPath()
    outer.addEllipse(QPointF(11.6, 12.0), 8.2, 8.2)
    cut = QPainterPath()
    cut.addEllipse(QPointF(15.9, 8.3), 7.1, 7.1)
    moon = outer.subtracted(cut)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QBrush(QColor(color)))
    painter.drawPath(moon)


def _draw_sun(painter: QPainter, color: str) -> None:
    painter.setPen(_stroke_pen(color, 1.8))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawEllipse(QPointF(12.0, 12.0), 3.9, 3.9)
    for index in range(8):
        angle = math.radians(index * 45.0)
        cos_a, sin_a = math.cos(angle), math.sin(angle)
        painter.drawLine(
            QPointF(12.0 + cos_a * 6.3, 12.0 + sin_a * 6.3),
            QPointF(12.0 + cos_a * 8.5, 12.0 + sin_a * 8.5),
        )


_DRAWERS = {
    "encrypt": lambda p, c: _draw_lock(p, c, open_shackle=False),
    "decrypt": lambda p, c: _draw_lock(p, c, open_shackle=True),
    "folder": _draw_folder,
    "key": _draw_key,
    "sign": _draw_shield_check,
    "settings": _draw_sliders,
    "upload": _draw_upload,
    "download": _draw_download,
    "file": _draw_file,
    "check": _draw_check_circle,
    "moon": _draw_moon,
    "sun": _draw_sun,
}


# ============================================================================ الأدوات العامة
def make_pixmap(kind: str, color: str, size: int = 24, dpr: float = 2.0) -> QPixmap:
    """يرسم أيقونة ويعيدها كـ QPixmap بدقة مضاعفة (dpr) لتظهر حادة على الشاشات الحديثة."""
    cache_key = (kind, color, size, dpr)
    cached = _PIXMAP_CACHE.get(cache_key)
    if cached is not None:
        return cached
    physical = max(1, int(round(size * dpr)))
    pixmap = QPixmap(physical, physical)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    painter.scale(physical / _VIEW, physical / _VIEW)
    _DRAWERS.get(kind, _draw_sliders)(painter, color)
    painter.end()
    pixmap.setDevicePixelRatio(dpr)
    _PIXMAP_CACHE[cache_key] = pixmap
    return pixmap


def make_icon(kind: str, color: str = NAV_ICON_IDLE) -> QIcon:
    """يعيد QIcon متعددة الأحجام باللون المطلوب (مع تخزين مؤقت)."""
    cache_key = (kind, color)
    cached = _ICON_CACHE.get(cache_key)
    if cached is not None:
        return cached
    icon = QIcon()
    for size in (16, 20, 24, 32, 48, 64):
        icon.addPixmap(make_pixmap(kind, color, size, 2.0))
    _ICON_CACHE[cache_key] = icon
    return icon


# ============================================================================ الشعار وأيقونة التطبيق
def _emblem() -> QImage | None:
    """شعار الدرع الرسمي (logo_emblem.png) بخلفية شفافة، مع تخزين مؤقت."""
    global _EMBLEM_CACHE, _EMBLEM_TRIED
    if not _EMBLEM_TRIED:
        _EMBLEM_TRIED = True
        image = QImage(str(_EMBLEM_FILE))
        _EMBLEM_CACHE = image if not image.isNull() else None
    return _EMBLEM_CACHE


def _render_logo(physical: int) -> QPixmap:
    """يرسم أيقونة التطبيق: الشعار الرسمي داخل بطاقة بيضاء بحواف دائرية.

    إن لم يتوفر ملف الشعار (logo_emblem.png) يعود إلى رسم قفل متجهي بسيط.
    """
    pixmap = QPixmap(physical, physical)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

    emblem = _emblem()
    if emblem is not None:
        rect = QRectF(0.5, 0.5, physical - 1.0, physical - 1.0)
        radius = physical * 0.24
        painter.setPen(QPen(QColor(15, 42, 77, 42), max(1.0, physical * 0.012)))
        painter.setBrush(QBrush(QColor("#ffffff")))
        painter.drawRoundedRect(rect, radius, radius)
        inner = int(round(physical * 0.88))
        scaled = emblem.scaled(
            inner,
            inner,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        painter.drawImage((physical - scaled.width()) / 2.0, (physical - scaled.height()) / 2.0, scaled)
        painter.end()
        return pixmap

    rect = QRectF(0.0, 0.0, physical, physical)
    gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
    gradient.setColorAt(0.0, QColor("#5b93ff"))
    gradient.setColorAt(1.0, QColor("#1f4fd8"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QBrush(gradient))
    painter.drawRoundedRect(rect, physical * 0.27, physical * 0.27)

    # رسم القفل داخل مساحة 24×24 ثم تكبيره ليتناسب مع الشعار
    inner = physical * 0.62
    painter.translate((physical - inner) / 2.0, (physical - inner) / 2.0)
    painter.scale(inner / _VIEW, inner / _VIEW)
    _draw_lock(painter, "#ffffff", open_shackle=False, width=2.1)
    painter.end()
    return pixmap


def make_logo_pixmap(size: int = 44, dpr: float = 2.0) -> QPixmap:
    """شعار جاهز للعرض في الشريط الجانبي."""
    physical = max(1, int(round(size * dpr)))
    pixmap = _render_logo(physical)
    pixmap.setDevicePixelRatio(dpr)
    return pixmap


def make_app_icon() -> QIcon:
    """أيقونة التطبيق والنافذة."""
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(_render_logo(size))
    return icon
