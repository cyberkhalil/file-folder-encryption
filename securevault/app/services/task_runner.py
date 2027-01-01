"""تنفيذ المهام الطويلة في خيوط خلفية عبر QThreadPool و QRunnable مع إشارات تقدم وإلغاء."""
from __future__ import annotations

import threading
import traceback
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot

from ..core.errors import OperationCancelled, SecureVaultError
from ..storage.logger import get_logger

_log = get_logger("tasks")


class TaskSignals(QObject):
    progress = Signal(float, str)
    finished = Signal(object)
    failed = Signal(str)
    cancelled = Signal()


class Task(QRunnable):
    """مهمة واحدة تُنفَّذ في خيط خلفي. الدالة المتوقعة: fn(progress=..., cancel_event=...) -> result."""

    def __init__(self, fn: Callable[..., Any]) -> None:
        super().__init__()
        self.fn = fn
        self.cancel_event = threading.Event()
        self.signals = TaskSignals()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self.cancel_event.set()

    def _progress(self, percent: float, message: str) -> None:
        self.signals.progress.emit(float(percent), str(message))

    @Slot()
    def run(self) -> None:  # يعمل في الخيط الخلفي
        try:
            result = self.fn(progress=self._progress, cancel_event=self.cancel_event)
        except OperationCancelled:
            self.signals.cancelled.emit()
        except SecureVaultError as exc:
            self.signals.failed.emit(str(exc) or exc.default_message)
        except Exception:  # noqa: BLE001 - لا نكشف تفاصيل داخلية للمستخدم
            _log.error("unexpected task failure: %s", traceback.format_exc())
            self.signals.failed.emit(
                "حدث خطأ غير متوقع أثناء تنفيذ العملية. راجع سجل التطبيق للمزيد من التفاصيل."
            )
        else:
            self.signals.finished.emit(result)


class TaskRunner(QObject):
    """يدير مهمة واحدة في كل مرة ويعيد نتائجها إلى الخيط الرئيسي (خيط الواجهة)."""

    def __init__(self, parent: QObject | None = None, max_threads: int = 2) -> None:
        super().__init__(parent)
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(max(1, max_threads))
        self._active: Task | None = None
        self._cb_progress: Callable[[float, str], None] | None = None
        self._cb_success: Callable[[Any], None] | None = None
        self._cb_error: Callable[[str], None] | None = None
        self._cb_cancelled: Callable[[], None] | None = None

    @property
    def is_busy(self) -> bool:
        return self._active is not None

    def submit(
        self,
        fn: Callable[..., Any],
        *,
        on_progress: Callable[[float, str], None] | None = None,
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[str], None] | None = None,
        on_cancelled: Callable[[], None] | None = None,
    ) -> Task | None:
        """يبدأ المهمة إن لم تكن هناك مهمة جارية. يعيد كائن المهمة أو None إن كان النظام مشغولاً."""
        if self._active is not None:
            return None
        task = Task(fn)
        self._active = task
        self._cb_progress = on_progress
        self._cb_success = on_success
        self._cb_error = on_error
        self._cb_cancelled = on_cancelled
        task.signals.progress.connect(self._handle_progress)
        task.signals.finished.connect(self._handle_finished)
        task.signals.failed.connect(self._handle_failed)
        task.signals.cancelled.connect(self._handle_cancelled)
        self._pool.start(task)
        return task

    def cancel(self) -> None:
        if self._active is not None:
            self._active.cancel()

    def wait_for_done(self, msecs: int = -1) -> bool:
        return self._pool.waitForDone(msecs)

    def _clear_active(self) -> None:
        self._active = None
        self._cb_progress = None
        self._cb_success = None
        self._cb_error = None
        self._cb_cancelled = None

    @Slot(float, str)
    def _handle_progress(self, percent: float, message: str) -> None:
        if self._cb_progress is not None:
            self._cb_progress(percent, message)

    @Slot(object)
    def _handle_finished(self, result: Any) -> None:
        callback = self._cb_success
        self._clear_active()
        if callback is not None:
            callback(result)

    @Slot(str)
    def _handle_failed(self, message: str) -> None:
        callback = self._cb_error
        self._clear_active()
        if callback is not None:
            callback(message)

    @Slot()
    def _handle_cancelled(self) -> None:
        callback = self._cb_cancelled
        self._clear_active()
        if callback is not None:
            callback()
