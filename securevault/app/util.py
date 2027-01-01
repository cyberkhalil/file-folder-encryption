"""أدوات مساعدة عامة (تواريخ، أحجام، أسماء ملفات آمنة)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

_UNSAFE_NAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def utc_now_iso() -> str:
    """الوقت الحالي بتوقيت UTC بصيغة ISO 8601."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def timestamp_for_filename() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def safe_filename(name: str, fallback: str = "decrypted_file") -> str:
    """يعيد اسم ملف آمن (بدون أي مكوّن مسار) مشتقاً من اسم قد يأتي من ترويسة غير موثوقة قبل التحقق."""
    if not name:
        return fallback
    # نقبل فقط المكوّن الأخير من أي مسار (يمنع Path Traversal)
    cleaned = name.replace("\\", "/").split("/")[-1].strip().strip(".")
    cleaned = _UNSAFE_NAME_CHARS.sub("_", cleaned)
    if cleaned in ("", ".", ".."):
        return fallback
    # أسماء الأجهزة المحجوزة في Windows
    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
    stem = cleaned.split(".")[0].upper()
    if stem in reserved:
        cleaned = f"_{cleaned}"
    return cleaned[:200]


def unique_path(path: Path) -> Path:
    """إن كان المسار موجوداً يضيف لاحقة رقمية: name (1).ext"""
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    parent = path.parent
    i = 1
    while True:
        candidate = parent / f"{stem} ({i}){suffix}"
        if not candidate.exists():
            return candidate
        i += 1


def format_size(num_bytes: int) -> str:
    """تنسيق حجم الملف بوحدات مقروءة."""
    if num_bytes < 0:
        return "—"
    units = ["بايت", "ك.ب", "م.ب", "ج.ب", "ت.ب"]
    value = float(num_bytes)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "بايت":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{num_bytes} بايت"


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f} مللي ثانية"
    if seconds < 60:
        return f"{seconds:.2f} ثانية"
    minutes, sec = divmod(int(seconds), 60)
    return f"{minutes} د {sec} ث"


def shorten_middle(text: str, head: int = 12, tail: int = 8) -> str:
    if len(text) <= head + tail + 3:
        return text
    return f"{text[:head]}…{text[-tail:]}"


def group_fingerprint(fingerprint: str) -> str:
    """تجميع البصمة في مجموعات من 4 خانات لتسهيل قراءتها ومقارنتها شفهياً."""
    clean = fingerprint.lower()
    return " ".join(clean[i:i + 4] for i in range(0, len(clean), 4)).upper()
