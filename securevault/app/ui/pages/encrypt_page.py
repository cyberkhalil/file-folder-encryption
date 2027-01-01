"""صفحة تشفير الملفات: اختيار ملف، طريقة الحماية (كلمة مرور/مفتاح عام)، الخوارزمية، والتوقيع."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QWidget,
)

from ...core.cipher_engine import ALG_AES_GCM, ALG_CHACHA20
from ...core.file_format import WRAP_PASSWORD
from ...services.common import EncryptResult
from ...util import format_duration, format_size
from ..helpers import PageHeader, clear_badge, field_label, hint_label, make_card, section_title, set_badge
from ..icons import make_icon
from ..widgets.drop_zone import DropZone
from ..widgets.protection import ProtectionSelector, populate_signing_combo
from .base import BasePage, open_folder


class EncryptPage(BasePage):
    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(win, parent)
        self._last_output: Path | None = None

        self.body.addWidget(
            PageHeader(
                "encrypt",
                "تشفير الملفات",
                "اختر ملفاً، ثم حدّد طريقة الحماية والخوارزمية. يُنتج التطبيق ملفاً مشفراً بامتداد .ucs يحمل السرية والسلامة معاً.",
            )
        )

        # ------------------------------------------------------------ بطاقة الملف
        file_card = make_card()
        file_layout = QGridLayout(file_card)
        file_layout.setContentsMargins(16, 14, 16, 14)
        file_layout.setHorizontalSpacing(10)
        file_layout.setVerticalSpacing(8)
        file_layout.addWidget(section_title("1) الملف المطلوب تشفيره"), 0, 0, 1, 3)
        self.drop = DropZone(
            "file",
            title="اسحب الملف وأفلته هنا، أو انقر للاختيار",
            dialog_title="اختر الملف المطلوب تشفيره",
        )
        self.drop.pathChanged.connect(self._on_source_changed)
        file_layout.addWidget(self.drop, 1, 0, 1, 3)

        file_layout.addWidget(field_label("ملف المخرجات (.ucs):"), 2, 0)
        self.output_edit = QLineEdit()
        self.output_edit.setPlaceholderText("يُحدَّد تلقائياً بجانب الملف الأصلي")
        self.output_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        browse_out = QPushButton("اختيار...")
        browse_out.setCursor(Qt.CursorShape.PointingHandCursor)
        browse_out.setToolTip("اختر مكان حفظ الملف المشفر")
        browse_out.clicked.connect(self._browse_output)
        file_layout.addWidget(self.output_edit, 2, 1)
        file_layout.addWidget(browse_out, 2, 2)
        self.body.addWidget(file_card)

        # ------------------------------------------------------------ بطاقة الحماية
        protect_card = make_card()
        protect_layout = QGridLayout(protect_card)
        protect_layout.setContentsMargins(16, 14, 16, 14)
        protect_layout.setVerticalSpacing(8)
        protect_layout.addWidget(section_title("2) طريقة الحماية"), 0, 0)
        self.protection = ProtectionSelector(self.ctx.key_service)
        protect_layout.addWidget(self.protection, 1, 0)
        self.body.addWidget(protect_card)

        # ------------------------------------------------------------ بطاقة الخيارات
        options_card = make_card()
        opt = QGridLayout(options_card)
        opt.setContentsMargins(16, 14, 16, 14)
        opt.setHorizontalSpacing(10)
        opt.setVerticalSpacing(8)
        opt.addWidget(section_title("3) خوارزمية التشفير والتوقيع الرقمي"), 0, 0, 1, 3)

        opt.addWidget(field_label("خوارزمية تشفير المحتوى:"), 1, 0)
        self.alg_combo = QComboBox()
        self.alg_combo.addItem(ALG_AES_GCM)
        self.alg_combo.addItem(ALG_CHACHA20)
        self.alg_combo.setMinimumWidth(240)
        self.alg_combo.setToolTip("AES-256-GCM هو الافتراضي؛ ChaCha20-Poly1305 بديل سريع في البرمجيات.")
        opt.addWidget(self.alg_combo, 1, 1, Qt.AlignmentFlag.AlignRight)

        self.sign_check = QCheckBox("توقيع الحزمة المشفرة رقمياً باستخدام Ed25519 (اختياري)")
        self.sign_check.setToolTip("يتطلب خزنة مفاتيح مفتوحة تحتوي على مفتاح Ed25519.")
        self.sign_check.toggled.connect(self._on_sign_toggled)
        opt.addWidget(self.sign_check, 2, 0, 1, 3)

        opt.addWidget(field_label("مفتاح التوقيع:"), 3, 0)
        self.signer_combo = QComboBox()
        self.signer_combo.setMinimumWidth(280)
        opt.addWidget(self.signer_combo, 3, 1, Qt.AlignmentFlag.AlignRight)
        self.signer_hint = hint_label("")
        opt.addWidget(self.signer_hint, 4, 0, 1, 3)
        opt.setColumnStretch(2, 1)
        self.body.addWidget(options_card)

        # ------------------------------------------------------------ الأزرار والنتيجة
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.encrypt_btn = QPushButton("تشفير الملف")
        self.encrypt_btn.setProperty("primary", True)
        self.encrypt_btn.setIcon(make_icon("encrypt", "#ffffff"))
        self.encrypt_btn.setIconSize(QSize(18, 18))
        self.encrypt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.encrypt_btn.clicked.connect(self._start_encrypt)
        self.clear_btn = QPushButton("تفريغ الحقول")
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self.reset)
        self.open_btn = QPushButton("فتح مجلد المخرجات")
        self.open_btn.setProperty("flat", True)
        self.open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_btn.clicked.connect(self._open_output_folder)
        self.open_btn.setVisible(False)
        actions.addWidget(self.encrypt_btn)
        actions.addWidget(self.clear_btn)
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
        self.protection.refresh_keys()
        self._refresh_signer_combo()

    def _refresh_signer_combo(self) -> None:
        has_keys = populate_signing_combo(self.signer_combo, self.ctx.key_service) > 0
        self.sign_check.setEnabled(has_keys)
        self.signer_combo.setEnabled(has_keys and self.sign_check.isChecked())
        if has_keys:
            self.signer_hint.setText("سيتم توقيع بصمة SHA-256 للحزمة (الترويسة + النص المشفر) بمفتاحك الخاص Ed25519.")
        elif self.sign_check.isChecked():
            self.sign_check.setChecked(False)
        if not has_keys:
            if self.ctx.key_service.is_unlocked:
                self.signer_hint.setText(
                    "لا يوجد مفتاح Ed25519 في خزنتك. ولّد مفتاحاً من صفحة «إدارة المفاتيح» لتفعيل التوقيع."
                )
            else:
                self.signer_hint.setText(
                    "لتفعيل التوقيع الرقمي افتح خزنة المفاتيح (أو أنشئها) من صفحة «إدارة المفاتيح»."
                )

    # ------------------------------------------------------------------ الأحداث
    def _on_source_changed(self, path: str) -> None:
        if path and Path(path).is_file():
            self.output_edit.setText(str(Path(path).with_name(Path(path).name + ".ucs")))
        self.win.status_message("تم اختيار الملف: " + Path(path).name if path else "")

    def _browse_output(self) -> None:
        start = self.output_edit.text().strip() or (self.drop.path() or "")
        if start:
            start = str(Path(start).parent) if Path(start).is_file() else str(Path(start).parent)
        selected, _ = QFileDialog.getSaveFileName(
            self, "اختر مكان حفظ الملف المشفر", start, "ملفات UCS المشفرة (*.ucs)"
        )
        if selected:
            if not selected.lower().endswith(".ucs"):
                selected += ".ucs"
            self.output_edit.setText(selected)

    def _on_sign_toggled(self, checked: bool) -> None:
        self.signer_combo.setEnabled(checked and self.signer_combo.count() > 0)

    def _open_output_folder(self) -> None:
        if self._last_output is not None:
            open_folder(self._last_output)

    # ------------------------------------------------------------------ التنفيذ
    def _start_encrypt(self) -> None:
        source = self.drop.path().strip()
        if not source or not Path(source).is_file():
            self._fail("اختر ملفاً موجوداً لتشفيره أولاً.")
            return
        ok, message = self.protection.validate()
        if not ok:
            self._fail(message)
            return
        signer = None
        if self.sign_check.isChecked():
            key_id = self.signer_combo.currentData()
            if not key_id:
                self._fail("اختر مفتاح التوقيع Ed25519 أو ألغِ خيار التوقيع.")
                return
            try:
                signer = self.ctx.key_service.get_signing_key(str(key_id))
            except Exception as exc:  # noqa: BLE001
                self._fail(str(exc))
                return

        output = self.output_edit.text().strip() or str(Path(source).with_name(Path(source).name + ".ucs"))
        if not output.lower().endswith(".ucs"):
            output += ".ucs"
        if Path(output).resolve() == Path(source).resolve():
            self._fail("لا يمكن أن يكون ملف المخرجات هو الملف المصدر نفسه.")
            return

        password = self.protection.password_value()
        recipient = self.protection.recipient()
        suite = self.alg_combo.currentText()
        params = self.ctx.settings_store.settings.argon_params()
        service = self.ctx.file_service

        def job(progress=None, cancel_event=None) -> EncryptResult:
            return service.encrypt_file(
                source,
                output,
                password=password,
                recipient=recipient,
                suite=suite,
                signer=signer,
                argon_params=params,
                progress=progress,
                cancel_event=cancel_event,
            )

        self.encrypt_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="تشفير الملف",
            on_success=self._done,
            on_error=self._task_error,
            on_cancelled=self._task_cancelled,
            restore=lambda: self.encrypt_btn.setEnabled(True),
        )

    def _done(self, result: EncryptResult) -> None:
        self._last_output = result.output_path
        self.open_btn.setVisible(True)
        msg = (
            f"تم تشفير الملف بنجاح.\n"
            f"المخرجات: {result.output_path}\n"
            f"الخوارزمية: {result.suite} — الطريقة: {'كلمة مرور' if result.wrap_alg == WRAP_PASSWORD else 'مفتاح عام'} — "
            f"التوقيع: {'مُوقّع رقمياً' if result.signed else 'غير موقّع'}\n"
            f"الحجم: {format_size(result.output_size)} — الزمن: {format_duration(result.elapsed)}"
        )
        set_badge(self.result_label, "ok", msg)
        self.win.notify(f"تم تشفير الملف: {Path(result.original_name).name} → {result.output_path.name}", "success")

    def _task_error(self, message: str) -> None:
        self._fail(message)

    def _task_cancelled(self) -> None:
        set_badge(self.result_label, "warn", "تم إلغاء عملية التشفير.")
        self.win.notify("تم إلغاء عملية التشفير.", "warn")

    def _fail(self, message: str) -> None:
        set_badge(self.result_label, "error", message)
        self.win.notify(message, "error")

    def reset(self) -> None:
        self.drop.clear()
        self.output_edit.clear()
        self.protection.clear()
        self.sign_check.setChecked(False)
        clear_badge(self.result_label)
        self.open_btn.setVisible(False)
        self._last_output = None
