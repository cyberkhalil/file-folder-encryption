"""صفحة التوقيع والتحقق: توقيع الملفات بـ Ed25519، التحقق من ملفات .sig، والتحقق من بصمة SHA-256."""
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
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ...services.common import SignResult, VerificationReport
from ...util import format_duration, group_fingerprint
from ..helpers import PageHeader, clear_badge, field_label, hint_label, make_card, section_title, set_badge
from ..icons import make_icon
from ..widgets.drop_zone import DropZone
from ..widgets.protection import populate_signing_combo, populate_verify_combo
from .base import BasePage


class SignPage(BasePage):
    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(win, parent)
        self.body.addWidget(
            PageHeader(
                "sign",
                "التوقيع والتحقق",
                "وقّع الملفات رقمياً بمفتاح Ed25519 لإثبات المصدر وسلامة المحتوى، أو تحقّق من توقيع ملف وملف .sig، أو افحص تطابق بصمة SHA-256.",
            )
        )

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_sign_tab(), "توقيع ملف")
        self.tabs.addTab(self._build_verify_tab(), "التحقق من التوقيع")
        self.tabs.addTab(self._build_hash_tab(), "التحقق من البصمة")
        self.body.addWidget(self.tabs)
        self.add_footer_stretch()
        self.refresh()

    # ================================================================== تبويب التوقيع
    def _build_sign_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        card = make_card()
        grid = QGridLayout(card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setVerticalSpacing(8)
        grid.addWidget(section_title("1) الملف المطلوب توقيعه"), 0, 0, 1, 3)
        self.sign_drop = DropZone(
            "file",
            title="اسحب الملف وأفلته هنا، أو انقر للاختيار",
            dialog_title="اختر الملف المطلوب توقيعه",
        )
        self.sign_drop.pathChanged.connect(self._on_sign_source_changed)
        grid.addWidget(self.sign_drop, 1, 0, 1, 3)

        grid.addWidget(field_label("ملف التوقيع (.sig):"), 2, 0)
        self.sig_output_edit = QLineEdit()
        self.sig_output_edit.setPlaceholderText("افتراضياً: بجانب الملف باسم <اسم الملف>.sig")
        self.sig_output_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        browse = QPushButton("اختيار...")
        browse.setCursor(Qt.CursorShape.PointingHandCursor)
        browse.clicked.connect(self._browse_sig_output)
        grid.addWidget(self.sig_output_edit, 2, 1)
        grid.addWidget(browse, 2, 2)
        layout.addWidget(card)

        key_card = make_card()
        key_layout = QGridLayout(key_card)
        key_layout.setContentsMargins(16, 14, 16, 14)
        key_layout.setVerticalSpacing(8)
        key_layout.addWidget(section_title("2) مفتاح التوقيع الخاص (Ed25519 من الخزنة)"), 0, 0, 1, 3)
        self.signer_combo = QComboBox()
        self.signer_combo.setMinimumWidth(300)
        key_layout.addWidget(self.signer_combo, 1, 0, Qt.AlignmentFlag.AlignRight)
        self.signer_hint = hint_label("")
        key_layout.addWidget(self.signer_hint, 2, 0, 1, 3)
        key_layout.setColumnStretch(1, 1)
        layout.addWidget(key_card)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.sign_btn = QPushButton("توقيع الملف")
        self.sign_btn.setProperty("primary", True)
        self.sign_btn.setIcon(make_icon("sign", "#ffffff"))
        self.sign_btn.setIconSize(QSize(18, 18))
        self.sign_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sign_btn.clicked.connect(self._start_sign)
        clear_btn = QPushButton("تفريغ الحقول")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self._reset_sign_tab)
        self.sign_open_btn = QPushButton("فتح مجلد التوقيع")
        self.sign_open_btn.setProperty("flat", True)
        self.sign_open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sign_open_btn.setVisible(False)
        self.sign_open_btn.clicked.connect(self._open_sig_folder)
        actions.addWidget(self.sign_btn)
        actions.addWidget(clear_btn)
        actions.addStretch(1)
        actions.addWidget(self.sign_open_btn)
        layout.addLayout(actions)

        self.sign_result_label = QLabel()
        self.sign_result_label.setWordWrap(True)
        self.sign_result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.sign_result_label)
        layout.addWidget(self.sign_result_label)
        self._last_sig_path: Path | None = None
        return tab

    # ================================================================== تبويب التحقق من التوقيع
    def _build_verify_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        card = make_card()
        grid = QGridLayout(card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setVerticalSpacing(8)
        grid.addWidget(section_title("1) الملف وملف التوقيع (.sig)"), 0, 0, 1, 3)
        self.verify_drop = DropZone(
            "file",
            title="اسحب الملف الأصلي وأفلته هنا، أو انقر للاختيار",
            dialog_title="اختر الملف المطلوب التحقق منه",
        )
        self.verify_drop.pathChanged.connect(self._on_verify_file_changed)
        grid.addWidget(self.verify_drop, 1, 0, 1, 3)
        grid.addWidget(field_label("ملف التوقيع (.sig):"), 2, 0)
        self.sig_path_edit = QLineEdit()
        self.sig_path_edit.setPlaceholderText("يُكتشف تلقائياً: <اسم الملف>.sig")
        self.sig_path_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        browse = QPushButton("اختيار...")
        browse.setCursor(Qt.CursorShape.PointingHandCursor)
        browse.clicked.connect(self._browse_sig_file)
        grid.addWidget(self.sig_path_edit, 2, 1)
        grid.addWidget(browse, 2, 2)
        layout.addWidget(card)

        key_card = make_card()
        key_layout = QGridLayout(key_card)
        key_layout.setContentsMargins(16, 14, 16, 14)
        key_layout.setVerticalSpacing(8)
        key_layout.addWidget(section_title("2) المفتاح العام للمُوقّع (Ed25519)"), 0, 0, 1, 3)
        self.verify_key_combo = QComboBox()
        self.verify_key_combo.setMinimumWidth(300)
        key_layout.addWidget(self.verify_key_combo, 1, 0, Qt.AlignmentFlag.AlignRight)
        key_layout.addWidget(
            hint_label(
                "اختر المفتاح العام Ed25519 للمُوقّع (من خزنتك أو من المفاتيح العامة المستوردة). "
                "سيتم التحقق من التوقيع ثم إعادة حساب بصمة SHA-256 للملف ومقارنتها بالبصمة الموقعة."
            ),
            2, 0, 1, 3,
        )
        key_layout.setColumnStretch(1, 1)
        layout.addWidget(key_card)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.verify_btn = QPushButton("التحقق من التوقيع")
        self.verify_btn.setProperty("primary", True)
        self.verify_btn.setIcon(make_icon("check", "#ffffff"))
        self.verify_btn.setIconSize(QSize(18, 18))
        self.verify_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.verify_btn.clicked.connect(self._start_verify)
        clear_btn = QPushButton("تفريغ الحقول")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self._reset_verify_tab)
        actions.addWidget(self.verify_btn)
        actions.addWidget(clear_btn)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.verify_result_label = QLabel()
        self.verify_result_label.setWordWrap(True)
        self.verify_result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.verify_result_label)
        layout.addWidget(self.verify_result_label)
        return tab

    # ================================================================== تبويب التحقق من البصمة
    def _build_hash_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        card = make_card()
        grid = QGridLayout(card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setVerticalSpacing(8)
        grid.addWidget(section_title("مقارنة بصمة SHA-256 لملف مع بصمة معلنة"), 0, 0, 1, 3)
        self.hash_drop = DropZone(
            "file",
            title="اسحب الملف وأفلته هنا، أو انقر للاختيار",
            dialog_title="اختر الملف المطلوب حساب بصمته",
        )
        grid.addWidget(self.hash_drop, 1, 0, 1, 3)
        grid.addWidget(field_label("البصمة المتوقعة (SHA-256):"), 2, 0)
        self.expected_hash_edit = QLineEdit()
        self.expected_hash_edit.setPlaceholderText("أدخل 64 خانة سداسية عشرية (يمكن نسخها من نتيجة التشفير/الموقع الرسمي)")
        self.expected_hash_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        grid.addWidget(self.expected_hash_edit, 2, 1, 1, 2)
        layout.addWidget(card)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.hash_btn = QPushButton("التحقق من البصمة")
        self.hash_btn.setProperty("primary", True)
        self.hash_btn.setIcon(make_icon("check", "#ffffff"))
        self.hash_btn.setIconSize(QSize(18, 18))
        self.hash_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.hash_btn.clicked.connect(self._start_hash_check)
        clear_btn = QPushButton("تفريغ الحقول")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self._reset_hash_tab)
        actions.addWidget(self.hash_btn)
        actions.addWidget(clear_btn)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.hash_result_label = QLabel()
        self.hash_result_label.setWordWrap(True)
        self.hash_result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.hash_result_label)
        layout.addWidget(self.hash_result_label)
        return tab

    # ================================================================== التحديث
    def refresh(self) -> None:
        count = populate_signing_combo(self.signer_combo, self.ctx.key_service)
        self.signer_combo.setEnabled(count > 0)
        self.sign_btn.setEnabled(count > 0)
        if count > 0:
            self.signer_hint.setText("سيُحسب SHA-256 للملف ثم يُوقَّع وصف الملف (الاسم، الحجم، الزمن، البصمة) بمفتاح Ed25519.")
        elif self.ctx.key_service.is_unlocked:
            self.signer_hint.setText(
                "لا يوجد مفتاح Ed25519 في خزنتك. ولّد مفتاحاً من صفحة «إدارة المفاتيح» لتفعيل التوقيع."
            )
        else:
            self.signer_hint.setText(
                "خزنة المفاتيح مقفلة. افتحها من صفحة «إدارة المفاتيح» لاختيار مفتاح التوقيع."
            )
        populate_verify_combo(self.verify_key_combo, self.ctx.key_service)

    # ================================================================== أحداث التوقيع
    def _on_sign_source_changed(self, path: str) -> None:
        if path:
            self.sig_output_edit.setText(path + ".sig")
            self.win.status_message(f"ملف جاهز للتوقيع: {Path(path).name}")

    def _browse_sig_output(self) -> None:
        start = self.sig_output_edit.text().strip() or self.sign_drop.path()
        selected, _ = QFileDialog.getSaveFileName(self, "اختر مكان حفظ ملف التوقيع", start, "ملفات التوقيع (*.sig)")
        if selected:
            if not selected.lower().endswith(".sig"):
                selected += ".sig"
            self.sig_output_edit.setText(selected)

    def _open_sig_folder(self) -> None:
        if self._last_sig_path is not None:
            from .base import open_folder

            open_folder(self._last_sig_path)

    def _start_sign(self) -> None:
        source = self.sign_drop.path().strip()
        if not source or not Path(source).is_file():
            self._sign_fail("اختر ملفاً موجوداً لتوقيعه أولاً.")
            return
        key_id = self.signer_combo.currentData()
        if not key_id:
            self._sign_fail("اختر مفتاح التوقيع Ed25519 (أو ولّده من صفحة إدارة المفاتيح أولاً).")
            return
        try:
            signer = self.ctx.key_service.get_signing_key(str(key_id))
        except Exception as exc:  # noqa: BLE001
            self._sign_fail(str(exc))
            return
        output = self.sig_output_edit.text().strip() or (source + ".sig")
        if not output.lower().endswith(".sig"):
            output += ".sig"
        service = self.ctx.sign_service

        def job(progress=None, cancel_event=None) -> SignResult:
            return service.sign_file(source, signer, output, progress=progress, cancel_event=cancel_event)

        self.sign_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="توقيع الملف",
            on_success=self._sign_done,
            on_error=self._sign_fail,
            on_cancelled=lambda: self._cancelled(self.sign_result_label, "التوقيع"),
            restore=self._restore_sign_button,
        )

    def _restore_sign_button(self) -> None:
        self.sign_btn.setEnabled(self.signer_combo.count() > 0)

    def _sign_done(self, result: SignResult) -> None:
        self._last_sig_path = result.sig_path
        self.sign_open_btn.setVisible(True)
        msg = (
            f"تم توقيع الملف رقمياً بنجاح.\n"
            f"ملف التوقيع: {result.sig_path}\n"
            f"بصمة SHA-256 للملف الموقّع: {result.file_sha256}\n"
            f"معرّف مفتاح التوقيع: {result.key_id} — الزمن: {format_duration(result.elapsed)}"
        )
        set_badge(self.sign_result_label, "ok", msg)
        self.win.notify(f"تم توقيع الملف وإنشاء: {result.sig_path.name}", "success")

    def _sign_fail(self, message: str) -> None:
        set_badge(self.sign_result_label, "error", message)
        self.win.notify(message, "error")

    def _reset_sign_tab(self) -> None:
        self.sign_drop.clear()
        self.sig_output_edit.clear()
        clear_badge(self.sign_result_label)
        self.sign_open_btn.setVisible(False)
        self._last_sig_path = None

    # ================================================================== أحداث التحقق
    def _on_verify_file_changed(self, path: str) -> None:
        if path:
            auto_sig = path + ".sig"
            if Path(auto_sig).is_file() and not self.sig_path_edit.text().strip():
                self.sig_path_edit.setText(auto_sig)
            self.win.status_message(f"ملف جاهز للتحقق: {Path(path).name}")

    def _browse_sig_file(self) -> None:
        start = self.sig_path_edit.text().strip() or self.verify_drop.path()
        selected, _ = QFileDialog.getOpenFileName(self, "اختر ملف التوقيع", start, "ملفات التوقيع (*.sig);;كل الملفات (*.*)")
        if selected:
            self.sig_path_edit.setText(selected)

    def _start_verify(self) -> None:
        file_path = self.verify_drop.path().strip()
        if not file_path or not Path(file_path).is_file():
            self._verify_fail("اختر الملف المطلوب التحقق منه أولاً.")
            return
        sig_path = self.sig_path_edit.text().strip()
        if not sig_path:
            candidate = file_path + ".sig"
            if Path(candidate).is_file():
                sig_path = candidate
                self.sig_path_edit.setText(candidate)
            else:
                self._verify_fail("حدّد ملف التوقيع (.sig) المراد التحقق منه.")
                return
        key_id = self.verify_key_combo.currentData()
        if not key_id:
            self._verify_fail("اختر المفتاح العام Ed25519 للمُوقّع من القائمة.")
            return
        try:
            verify_key = self.ctx.key_service.get_verification_key(str(key_id))
        except Exception as exc:  # noqa: BLE001
            self._verify_fail(str(exc))
            return
        service = self.ctx.sign_service

        def job(progress=None, cancel_event=None) -> VerificationReport:
            return service.verify_file(file_path, sig_path, verify_key, progress=progress, cancel_event=cancel_event)

        self.verify_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="التحقق من التوقيع",
            on_success=self._verify_done,
            on_error=self._verify_fail,
            on_cancelled=lambda: self._cancelled(self.verify_result_label, "التحقق من التوقيع"),
            restore=lambda: self.verify_btn.setEnabled(True),
        )

    def _verify_done(self, report: VerificationReport) -> None:
        kind = "ok" if report.valid else "error"
        lines = [f"{report.title}\n{report.message}"]
        if report.actual_sha256:
            lines.append(f"بصمة الملف الفعلية: {report.actual_sha256}")
        if report.expected_sha256 and report.expected_sha256 != report.actual_sha256:
            lines.append(f"البصمة في ملف التوقيع: {report.expected_sha256}")
        if report.key_id:
            lines.append(f"معرّف مفتاح التوقيع: {report.key_id}")
        if report.fingerprint:
            lines.append(f"بصمة المفتاح العام: {group_fingerprint(report.fingerprint)}")
        if report.signed_at:
            lines.append(f"زمن التوقيع (UTC): {report.signed_at}")
        for detail in report.details:
            lines.append("• " + detail)
        set_badge(self.verify_result_label, kind, "\n".join(lines))
        self.win.notify(
            ("التحقق ناجح: " if report.valid else "فشل التحقق: ") + report.title,
            "success" if report.valid else "error",
        )

    def _verify_fail(self, message: str) -> None:
        set_badge(self.verify_result_label, "error", message)
        self.win.notify(message, "error")

    def _reset_verify_tab(self) -> None:
        self.verify_drop.clear()
        self.sig_path_edit.clear()
        clear_badge(self.verify_result_label)

    # ================================================================== أحداث البصمة
    def _start_hash_check(self) -> None:
        file_path = self.hash_drop.path().strip()
        if not file_path or not Path(file_path).is_file():
            self._hash_fail("اختر ملفاً موجوداً لحساب بصمته أولاً.")
            return
        expected = self.expected_hash_edit.text().strip()
        if not expected:
            self._hash_fail("أدخل البصمة المتوقعة (64 خانة سداسية عشرية).")
            return
        service = self.ctx.sign_service

        def job(progress=None, cancel_event=None) -> VerificationReport:
            return service.verify_hash_only(file_path, expected, progress=progress, cancel_event=cancel_event)

        self.hash_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="التحقق من بصمة SHA-256",
            on_success=self._hash_done,
            on_error=self._hash_fail,
            on_cancelled=lambda: self._cancelled(self.hash_result_label, "التحقق من البصمة"),
            restore=lambda: self.hash_btn.setEnabled(True),
        )

    def _hash_done(self, report: VerificationReport) -> None:
        lines = [
            report.title,
            report.message,
            f"بصمة الملف الفعلية: {report.actual_sha256}",
            f"البصمة المتوقعة: {report.expected_sha256}",
        ]
        set_badge(self.hash_result_label, "ok" if report.valid else "error", "\n".join(lines))
        self.win.notify(
            ("البصمة متطابقة: " if report.valid else "البصمة غير متطابقة: ") + Path(report.file_path).name,
            "success" if report.valid else "error",
        )

    def _hash_fail(self, message: str) -> None:
        set_badge(self.hash_result_label, "error", message)
        self.win.notify(message, "error")

    def _reset_hash_tab(self) -> None:
        self.hash_drop.clear()
        self.expected_hash_edit.clear()
        clear_badge(self.hash_result_label)

    # ================================================================== مشترك
    def _cancelled(self, label: QLabel, what: str) -> None:
        set_badge(label, "warn", f"تم إلغاء عملية {what}.")
        self.win.notify(f"تم إلغاء عملية {what}.", "warn")
