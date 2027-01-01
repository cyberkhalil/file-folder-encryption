"""صفحة فك تشفير الملفات: قراءة ترويسة .ucs، اختيار مفتاح الفك أو كلمة المرور، والتحقق من التوقيع المضمن."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QWidget,
)

from ...core.errors import SecureVaultError
from ...core.file_format import WRAP_PASSWORD
from ...services.common import DecryptResult
from ...services.file_service import FileInfo
from ...util import format_duration, format_size
from ..helpers import PageHeader, clear_badge, field_label, hint_label, make_card, section_title, set_badge
from ..icons import make_icon
from ..widgets.drop_zone import DropZone
from ..widgets.protection import UnwrapSelector, populate_verify_combo
from .base import BasePage, open_folder

_SIGNATURE_STATUS_TEXT = {
    "verified": "التوقيع الرقمي المضمن صحيح ✓",
    "unverified": "الحزمة موقعة لكن لم يُقدَّم مفتاح عام للتحقق منها",
    "none": "الحزمة غير موقعة رقمياً",
    "not_signed": "الحزمة غير موقعة رقمياً",
}


class DecryptPage(BasePage):
    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(win, parent)
        self._info: FileInfo | None = None
        self._last_output: Path | None = None

        self.body.addWidget(
            PageHeader(
                "decrypt",
                "فك تشفير الملفات",
                "اختر ملفاً مشفراً (.ucs)، أدخل كلمة المرور أو المفتاح الخاص المناسب، ثم استعد الملف الأصلي. يُكتشف أي تعديل على الملف قبل إنتاج الناتج.",
            )
        )

        # ------------------------------------------------------------ بطاقة الملف
        file_card = make_card()
        grid = QGridLayout(file_card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setVerticalSpacing(8)
        grid.addWidget(section_title("1) الملف المشفر (.ucs)"), 0, 0, 1, 3)
        self.drop = DropZone(
            "file",
            title="اسحب الملف المشفر (.ucs) وأفلته هنا، أو انقر للاختيار",
            filters="ملفات UCS المشفرة (*.ucs *.ucsf);;كل الملفات (*.*)",
            dialog_title="اختر الملف المشفر",
        )
        self.drop.pathChanged.connect(self._on_file_changed)
        grid.addWidget(self.drop, 1, 0, 1, 3)

        self.info_label = QLabel()
        self.info_label.setWordWrap(True)
        self.info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.info_label)
        grid.addWidget(self.info_label, 2, 0, 1, 3)
        self.body.addWidget(file_card)

        # ------------------------------------------------------------ بطاقة المفتاح/كلمة المرور
        key_card = make_card()
        key_layout = QGridLayout(key_card)
        key_layout.setContentsMargins(16, 14, 16, 14)
        key_layout.setVerticalSpacing(8)
        key_layout.addWidget(section_title("2) وسيلة فك التشفير"), 0, 0, 1, 3)
        self.unwrap = UnwrapSelector(self.ctx.key_service)
        key_layout.addWidget(self.unwrap, 1, 0, 1, 3)

        key_layout.addWidget(field_label("مفتاح التحقق من التوقيع المضمن (اختياري):"), 2, 0)
        self.verify_combo = QComboBox()
        self.verify_combo.setMinimumWidth(280)
        key_layout.addWidget(self.verify_combo, 2, 1, Qt.AlignmentFlag.AlignRight)
        key_layout.setColumnStretch(2, 1)
        key_layout.addWidget(
            hint_label(
                "إن كانت الحزمة موقعة رقمياً فاختر المفتاح العام Ed25519 للمُرسل للتحقق من سلامتها ومصدرها قبل فك التشفير."
            ),
            3,
            0,
            1,
            3,
        )
        self.body.addWidget(key_card)

        # ------------------------------------------------------------ بطاقة المخرجات
        out_card = make_card()
        out_layout = QGridLayout(out_card)
        out_layout.setContentsMargins(16, 14, 16, 14)
        out_layout.setVerticalSpacing(8)
        out_layout.addWidget(section_title("3) مجلد استعادة الملف"), 0, 0, 1, 3)
        out_layout.addWidget(field_label("مجلد المخرجات:"), 1, 0)
        self.output_dir_edit = QLineEdit()
        self.output_dir_edit.setPlaceholderText("افتراضياً: المجلد نفسه الذي يحتوي الملف المشفر")
        self.output_dir_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        browse = QPushButton("اختيار...")
        browse.setCursor(Qt.CursorShape.PointingHandCursor)
        browse.clicked.connect(self._browse_output_dir)
        out_layout.addWidget(self.output_dir_edit, 1, 1)
        out_layout.addWidget(browse, 1, 2)
        self.body.addWidget(out_card)

        # ------------------------------------------------------------ الأزرار والنتيجة
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.decrypt_btn = QPushButton("فك تشفير الملف")
        self.decrypt_btn.setProperty("primary", True)
        self.decrypt_btn.setIcon(make_icon("decrypt", "#ffffff"))
        self.decrypt_btn.setIconSize(QSize(18, 18))
        self.decrypt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.decrypt_btn.setEnabled(False)
        self.decrypt_btn.clicked.connect(self._start_decrypt)
        clear_btn = QPushButton("تفريغ الحقول")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self.reset)
        self.open_btn = QPushButton("فتح مجلد المخرجات")
        self.open_btn.setProperty("flat", True)
        self.open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_btn.clicked.connect(self._open_output_folder)
        self.open_btn.setVisible(False)
        actions.addWidget(self.decrypt_btn)
        actions.addWidget(clear_btn)
        actions.addStretch(1)
        actions.addWidget(self.open_btn)
        self.body.addLayout(actions)

        self.result_label = QLabel()
        self.result_label.setWordWrap(True)
        self.result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.result_label)
        self.body.addWidget(self.result_label)
        self.add_footer_stretch()

        self.refresh()

    # ------------------------------------------------------------------ التحديث
    def refresh(self) -> None:
        populate_verify_combo(self.verify_combo, self.ctx.key_service)
        self.unwrap.refresh_keys()

    # ------------------------------------------------------------------ الأحداث
    def _on_file_changed(self, path: str) -> None:
        self._info = None
        self.decrypt_btn.setEnabled(False)
        self.unwrap.clear()
        clear_badge(self.info_label)
        if not path:
            return
        try:
            info = self.ctx.file_service.read_info(path)
        except SecureVaultError as exc:
            set_badge(self.info_label, "error", f"تعذّر قراءة الملف المشفر: {exc}")
            self.win.notify(f"تعذّر قراءة الملف المشفر: {exc}", "error")
            return
        except OSError as exc:
            set_badge(self.info_label, "error", f"تعذّر فتح الملف: {exc}")
            return
        self._info = info
        header = info.header
        if header.kind == "folder":
            set_badge(
                self.info_label,
                "warn",
                "هذا الملف حزمة مجلد مشفرة (.ucsf). لفك تشفيرها استخدم صفحة «تشفير المجلدات» ← تبويب «فك تشفير مجلد».",
            )
            self.win.notify("الملف المحدد حزمة مجلد؛ استخدم صفحة المجلدات لفك تشفيره.", "warn")
            return
        signed_text = "نعم (Ed25519)" if header.is_signed else "لا"
        details = (
            f"الاسم الأصلي: {header.original_name or '—'}\n"
            f"الحجم الأصلي: {format_size(header.original_size)} — حجم الملف المشفر: {format_size(info.file_size)}\n"
            f"خوارزمية التشفير: {info.suite_name} — حماية المفتاح: {header.wrap_name}\n"
            f"التوقيع الرقمي المضمن: {signed_text}"
        )
        if header.key_id:
            details += f"\nمعرّف المفتاح المطلوب: {header.key_id}"
        set_badge(self.info_label, "info", details)
        self.unwrap.configure(header.wrap_alg, header.key_id)
        if not self.output_dir_edit.text().strip():
            self.output_dir_edit.setText(str(Path(path).parent))
        self.decrypt_btn.setEnabled(True)
        self.win.status_message(f"ملف مشفر جاهز لفك التشفير: {Path(path).name}")

    def _browse_output_dir(self) -> None:
        start = self.output_dir_edit.text().strip() or (str(Path(self.drop.path()).parent) if self.drop.path() else "")
        selected = QFileDialog.getExistingDirectory(self, "اختر مجلد استعادة الملف", start)
        if selected:
            self.output_dir_edit.setText(selected)

    def _open_output_folder(self) -> None:
        if self._last_output is not None:
            open_folder(self._last_output)

    # ------------------------------------------------------------------ التنفيذ
    def _start_decrypt(self) -> None:
        if self._info is None:
            self._fail("اختر ملفاً مشفراً صالحاً أولاً.")
            return
        ok, message = self.unwrap.validate()
        if not ok:
            self._fail(message)
            return
        verify_key = None
        verify_id = self.verify_combo.currentData()
        if verify_id:
            try:
                verify_key = self.ctx.key_service.get_verification_key(str(verify_id))
            except Exception as exc:  # noqa: BLE001
                self._fail(str(exc))
                return
        source = self.drop.path()
        output_dir = self.output_dir_edit.text().strip() or str(Path(source).parent)
        password = self.unwrap.password_value()
        private_key = self.unwrap.private_key()
        service = self.ctx.file_service

        def job(progress=None, cancel_event=None) -> DecryptResult:
            return service.decrypt_file(
                source,
                output_dir,
                password=password,
                private_key=private_key,
                verify_key=verify_key,
                progress=progress,
                cancel_event=cancel_event,
            )

        self.decrypt_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="فك تشفير الملف",
            on_success=self._done,
            on_error=self._task_error,
            on_cancelled=self._task_cancelled,
            restore=lambda: self.decrypt_btn.setEnabled(True),
        )

    def _done(self, result: DecryptResult) -> None:
        self._last_output = result.output_path
        self.open_btn.setVisible(True)
        sig_text = _SIGNATURE_STATUS_TEXT.get(result.signature_status, result.signature_status)
        msg = (
            f"تم فك التشفير بنجاح.\n"
            f"الملف المستعاد: {result.output_path}\n"
            f"الحجم: {format_size(result.size)} — الزمن: {format_duration(result.elapsed)}\n"
            f"بصمة SHA-256 للملف المستعاد: {result.sha256}\n"
            f"حالة التوقيع: {sig_text}"
        )
        badge_kind = "warn" if result.signature_status == "unverified" else "ok"
        set_badge(self.result_label, badge_kind, msg)
        self.win.notify(f"تم فك تشفير الملف واستعادته: {result.output_path.name}", "success")

    def _task_error(self, message: str) -> None:
        self._fail(message)

    def _task_cancelled(self) -> None:
        set_badge(self.result_label, "warn", "تم إلغاء عملية فك التشفير.")
        self.win.notify("تم إلغاء عملية فك التشفير.", "warn")

    def _fail(self, message: str) -> None:
        set_badge(self.result_label, "error", message)
        self.win.notify(message, "error")

    def reset(self) -> None:
        self.drop.clear()
        self.output_dir_edit.clear()
        self.unwrap.clear()
        self._info = None
        self._last_output = None
        clear_badge(self.info_label)
        clear_badge(self.result_label)
        self.open_btn.setVisible(False)
        self.decrypt_btn.setEnabled(False)
