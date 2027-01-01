"""منطقة سحب وإفلات لاختيار ملف أو مجلد (تدعم النقر أيضاً)."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QMouseEvent
from PySide6.QtWidgets import QFileDialog, QFrame, QLabel, QVBoxLayout, QWidget

from ..helpers import repolish


class DropZone(QFrame):
    """إطار يقبل إفلات ملف/مجلد أو يفتح نافذة اختيار عند النقر عليه."""

    pathChanged = Signal(str)

    def __init__(
        self,
        accept: str = "file",
        *,
        title: str | None = None,
        filters: str = "",
        dialog_title: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._accept = "folder" if accept == "folder" else "file"
        self._filters = filters
        self._dialog_title = dialog_title or (
            "اختر المجلد" if self._accept == "folder" else "اختر الملف"
        )
        self._path = ""
        self.setProperty("dropzone", True)
        self.setAcceptDrops(True)
        self.setMinimumHeight(92)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(4)

        default_title = (
            "اسحب المجلد وأفلته هنا، أو انقر للاختيار"
            if self._accept == "folder"
            else "اسحب الملف وأفلته هنا، أو انقر للاختيار"
        )
        self._title = QLabel(title or default_title)
        self._title.setObjectName("DropTitle")
        self._title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._title.setWordWrap(True)

        self._path_label = QLabel("لم يتم اختيار أي عنصر بعد")
        self._path_label.setObjectName("DropPath")
        self._path_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._path_label.setWordWrap(True)

        layout.addStretch(1)
        layout.addWidget(self._title)
        layout.addWidget(self._path_label)
        layout.addStretch(1)

    # ------------------------------------------------------------------ الحالة
    def path(self) -> str:
        return self._path

    def set_path(self, path: str | Path | None, *, emit: bool = True) -> None:
        text = str(path) if path else ""
        if text == self._path:
            return
        self._path = text
        self._path_label.setText(text or "لم يتم اختيار أي عنصر بعد")
        if emit:
            self.pathChanged.emit(text)

    def clear(self) -> None:
        self.set_path("")

    def _is_acceptable(self, path: Path) -> bool:
        if self._accept == "folder":
            return path.is_dir()
        return path.is_file()

    # ------------------------------------------------------------------ السحب والإفلات
    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802 - Qt API
        if self._first_acceptable_path(event) is not None:
            self.setProperty("drag", True)
            repolish(self)
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event) -> None:  # noqa: N802 - Qt API
        self.setProperty("drag", False)
        repolish(self)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802 - Qt API
        self.setProperty("drag", False)
        repolish(self)
        path = self._first_acceptable_path(event)
        if path is None:
            event.ignore()
            return
        event.acceptProposedAction()
        self.set_path(path)

    @staticmethod
    def _first_local_path(event) -> Path | None:
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return None
        for url in mime.urls():
            if url.isLocalFile():
                return Path(url.toLocalFile())
        return None

    def _first_acceptable_path(self, event) -> Path | None:
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return None
        for url in mime.urls():
            if url.isLocalFile():
                candidate = Path(url.toLocalFile())
                if self._is_acceptable(candidate):
                    return candidate
        return None

    # ------------------------------------------------------------------ النقر للاختيار
    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            self.browse()
        super().mousePressEvent(event)

    def browse(self) -> None:
        start = str(Path(self._path).parent) if self._path else ""
        if self._accept == "folder":
            selected = QFileDialog.getExistingDirectory(self, self._dialog_title, start)
        else:
            selected, _ = QFileDialog.getOpenFileName(
                self, self._dialog_title, start, self._filters
            )
        if selected:
            candidate = Path(selected)
            if self._is_acceptable(candidate):
                self.set_path(candidate)
