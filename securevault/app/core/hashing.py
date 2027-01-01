"""حساب بصمات SHA-256 بطريقة تدفقية (مناسبة للملفات الكبيرة)."""
from __future__ import annotations

import hashlib
import hmac
import threading
from pathlib import Path
from typing import Callable, Optional

from .errors import OperationCancelled

CHUNK_SIZE = 1024 * 1024  # 1 MiB

ProgressCallback = Optional[Callable[[float, str], None]]


class StreamingHasher:
    """غلاف بسيط حول hashlib.sha256 لتحديث البصمة على دفعات."""

    def __init__(self) -> None:
        self._h = hashlib.sha256()

    def update(self, data: bytes) -> None:
        self._h.update(data)

    def digest(self) -> bytes:
        return self._h.digest()

    def hexdigest(self) -> str:
        return self._h.hexdigest()

    def copy(self) -> "StreamingHasher":
        clone = StreamingHasher.__new__(StreamingHasher)
        clone._h = self._h.copy()
        return clone


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(
    path: str | Path,
    *,
    chunk_size: int = CHUNK_SIZE,
    cancel_event: Optional[threading.Event] = None,
    progress: ProgressCallback = None,
    progress_span: tuple[float, float] = (0.0, 100.0),
) -> str:
    """يحسب بصمة SHA-256 لملف على شكل كتل دون تحميله كاملاً في الذاكرة."""
    path = Path(path)
    total = path.stat().st_size
    hasher = hashlib.sha256()
    done = 0
    start, end = progress_span
    with path.open("rb") as fh:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled()
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
            done += len(chunk)
            if progress is not None:
                frac = (done / total) if total else 1.0
                progress(start + (end - start) * frac, "جاري حساب بصمة SHA-256...")
    return hasher.hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """مقارنة ثابتة الزمن لحمايتها من هجمات التوقيت."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
