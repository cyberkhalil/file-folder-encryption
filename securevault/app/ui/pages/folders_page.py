"""صفحة تشفير المجلدات وفك تشفيرها (أرشيف ZIP مضغوط ثم مشفّر بامتداد .ucsf)."""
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
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ...core.cipher_engine import ALG_AES_GCM, ALG_CHACHA20
from ...core.errors import SecureVaultError
from ...core.file_format import WRAP_PASSWORD
from ...services.common import DecryptResult, EncryptResult
from ...services.file_service import FileInfo
from ...util import format_duration, format_size
from ..helpers import PageHeader, clear_badge, field_label, hint_label, make_card, section_title, set_badge
from ..icons import make_icon
from ..widgets.drop_zone import DropZone
from ..widgets.protection import (
    ProtectionSelector,
    UnwrapSelector,
    populate_signing_combo,
    populate_verify_combo,
)
from .base import BasePage, open_folder
from .decrypt_page import _SIGNATURE_STATUS_TEXT


class FoldersPage(BasePage):
    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(win, parent)
        self._info: FileInfo | None = None
        self._last_encrypt_output: Path | None = None
        self._last_decrypt_output: Path | None = None

        self.body.addWidget(
            PageHeader(
                "folder",
                "تشفير المجلدات",
                "يُحوَّل المجلد كاملاً (مع مجلداته الفرعية وأسمائه العربية) إلى أرشيف مضغوط ثم يُشفَّر كملف واحد .ucsf، ويُستعاد لاحقاً ببنيته الأصلية.",
            )
        )

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_encrypt_tab(), "تشفير مجلد")
        self.tabs.addTab(self._build_decrypt_tab(), "فك تشفير مجلد")
        self.body.addWidget(self.tabs)
        self.add_footer_stretch()
        self.refresh()

    # ================================================================== تبويب التشفير
    def _build_encrypt_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        file_card = make_card()
        grid = QGridLayout(file_card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setVerticalSpacing(8)
        grid.addWidget(section_title("1) المجلد المطلوب تشفيره"), 0, 0, 1, 3)
        self.folder_drop = DropZone(
            "folder",
            title="اسحب المجلد وأفلته هنا، أو انقر للاختيار",
            dialog_title="اختر المجلد المطلوب تشفيره",
        )
        self.folder_drop.pathChanged.connect(self._on_folder_changed)
        grid.addWidget(self.folder_drop, 1, 0, 1, 3)

        grid.addWidget(field_label("ملف المخرجات (.ucsf):"), 2, 0)
        self.folder_output_edit = QLineEdit()
        self.folder_output_edit.setPlaceholderText("يُحدَّد تلقائياً بجانب المجلد الأصلي (خارج المجلد)")
        self.folder_output_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        browse = QPushButton("اختيار...")
        browse.setCursor(Qt.CursorShape.PointingHandCursor)
        browse.clicked.connect(self._browse_folder_output)
        grid.addWidget(self.folder_output_edit, 2, 1)
        grid.addWidget(browse, 2, 2)
        layout.addWidget(file_card)

        protect_card = make_card()
        p_layout = QVBoxLayout(protect_card)
        p_layout.setContentsMargins(16, 14, 16, 14)
        p_layout.setSpacing(8)
        p_layout.addWidget(section_title("2) طريقة الحماية"))
        self.folder_protection = ProtectionSelector(self.ctx.key_service)
        p_layout.addWidget(self.folder_protection)
        layout.addWidget(protect_card)

        opt_card = make_card()
        opt = QGridLayout(opt_card)
        opt.setContentsMargins(16, 14, 16, 14)
        opt.setHorizontalSpacing(10)
        opt.setVerticalSpacing(8)
        opt.addWidget(section_title("3) خوارزمية التشفير والتوقيع الرقمي"), 0, 0, 1, 3)
        opt.addWidget(field_label("خوارزمية تشفير المحتوى:"), 1, 0)
        self.folder_alg_combo = QComboBox()
        self.folder_alg_combo.addItem(ALG_AES_GCM)
        self.folder_alg_combo.addItem(ALG_CHACHA20)
        self.folder_alg_combo.setMinimumWidth(240)
        opt.addWidget(self.folder_alg_combo, 1, 1, Qt.AlignmentFlag.AlignRight)
        self.folder_sign_check = QCheckBox("توقيع الحزمة المشفرة رقمياً باستخدام Ed25519 (اختياري)")
        self.folder_sign_check.toggled.connect(self._on_folder_sign_toggled)
        opt.addWidget(self.folder_sign_check, 2, 0, 1, 3)
        opt.addWidget(field_label("مفتاح التوقيع:"), 3, 0)
        self.folder_signer_combo = QComboBox()
        self.folder_signer_combo.setMinimumWidth(280)
        opt.addWidget(self.folder_signer_combo, 3, 1, Qt.AlignmentFlag.AlignRight)
        self.folder_signer_hint = hint_label("")
        opt.addWidget(self.folder_signer_hint, 4, 0, 1, 3)
        opt.setColumnStretch(2, 1)
        layout.addWidget(opt_card)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.folder_encrypt_btn = QPushButton("تشفير المجلد")
        self.folder_encrypt_btn.setProperty("primary", True)
        self.folder_encrypt_btn.setIcon(make_icon("encrypt", "#ffffff"))
        self.folder_encrypt_btn.setIconSize(QSize(18, 18))
        self.folder_encrypt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.folder_encrypt_btn.clicked.connect(self._start_folder_encrypt)
        clear_btn = QPushButton("تفريغ الحقول")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self.reset_encrypt_tab)
        self.folder_open_btn = QPushButton("فتح مجلد المخرجات")
        self.folder_open_btn.setProperty("flat", True)
        self.folder_open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.folder_open_btn.clicked.connect(self._open_encrypt_output)
        self.folder_open_btn.setVisible(False)
        actions.addWidget(self.folder_encrypt_btn)
        actions.addWidget(clear_btn)
        actions.addStretch(1)
        actions.addWidget(self.folder_open_btn)
        layout.addLayout(actions)

        self.folder_result_label = QLabel()
        self.folder_result_label.setWordWrap(True)
        self.folder_result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.folder_result_label)
        layout.addWidget(self.folder_result_label)
        return tab

    # ================================================================== تبويب فك التشفير
    def _build_decrypt_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        file_card = make_card()
        grid = QGridLayout(file_card)
        grid.setContentsMargins(16, 14, 16, 14)
        grid.setVerticalSpacing(8)
        grid.addWidget(section_title("1) حزمة المجلد المشفرة (.ucsf)"), 0, 0, 1, 3)
        self.ucsf_drop = DropZone(
            "file",
            title="اسحب حزمة المجلد (.ucsf) وأفلتها هنا، أو انقر للاختيار",
            filters="حزم المجلدات المشفرة (*.ucsf *.ucs);;كل الملفات (*.*)",
            dialog_title="اختر حزمة المجلد المشفرة",
        )
        self.ucsf_drop.pathChanged.connect(self._on_ucsf_changed)
        grid.addWidget(self.ucsf_drop, 1, 0, 1, 3)
        self.ucsf_info_label = QLabel()
        self.ucsf_info_label.setWordWrap(True)
        self.ucsf_info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.ucsf_info_label)
        grid.addWidget(self.ucsf_info_label, 2, 0, 1, 3)
        layout.addWidget(file_card)

        key_card = make_card()
        key_layout = QGridLayout(key_card)
        key_layout.setContentsMargins(16, 14, 16, 14)
        key_layout.setVerticalSpacing(8)
        key_layout.addWidget(section_title("2) وسيلة فك التشفير"), 0, 0, 1, 3)
        self.folder_unwrap = UnwrapSelector(self.ctx.key_service)
        key_layout.addWidget(self.folder_unwrap, 1, 0, 1, 3)
        key_layout.addWidget(field_label("مفتاح التحقق من التوقيع المضمن (اختياري):"), 2, 0)
        self.folder_verify_combo = QComboBox()
        self.folder_verify_combo.setMinimumWidth(280)
        key_layout.addWidget(self.folder_verify_combo, 2, 1, Qt.AlignmentFlag.AlignRight)
        key_layout.setColumnStretch(2, 1)
        key_layout.addWidget(
            hint_label("اختر المفتاح العام Ed25519 للمُرسل للتحقق من التوقيع المضمن قبل الاستخراج."),
            3, 0, 1, 3,
        )
        layout.addWidget(key_card)

        out_card = make_card()
        out = QGridLayout(out_card)
        out.setContentsMargins(16, 14, 16, 14)
        out.setVerticalSpacing(8)
        out.addWidget(section_title("3) مجلد استعادة المجلد"), 0, 0, 1, 3)
        out.addWidget(field_label("مجلد المخرجات:"), 1, 0)
        self.folder_dest_edit = QLineEdit()
        self.folder_dest_edit.setPlaceholderText("افتراضياً: المجلد نفسه الذي يحتوي الحزمة المشفرة")
        self.folder_dest_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        browse = QPushButton("اختيار...")
        browse.setCursor(Qt.CursorShape.PointingHandCursor)
        browse.clicked.connect(self._browse_folder_dest)
        out.addWidget(self.folder_dest_edit, 1, 1)
        out.addWidget(browse, 1, 2)
        layout.addWidget(out_card)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.folder_decrypt_btn = QPushButton("فك تشفير المجلد")
        self.folder_decrypt_btn.setProperty("primary", True)
        self.folder_decrypt_btn.setIcon(make_icon("decrypt", "#ffffff"))
        self.folder_decrypt_btn.setIconSize(QSize(18, 18))
        self.folder_decrypt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.folder_decrypt_btn.setEnabled(False)
        self.folder_decrypt_btn.clicked.connect(self._start_folder_decrypt)
        clear_btn = QPushButton("تفريغ الحقول")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self.reset_decrypt_tab)
        self.decrypt_open_btn = QPushButton("فتح مجلد المخرجات")
        self.decrypt_open_btn.setProperty("flat", True)
        self.decrypt_open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.decrypt_open_btn.clicked.connect(self._open_decrypt_output)
        self.decrypt_open_btn.setVisible(False)
        actions.addWidget(self.folder_decrypt_btn)
        actions.addWidget(clear_btn)
        actions.addStretch(1)
        actions.addWidget(self.decrypt_open_btn)
        layout.addLayout(actions)

        self.folder_decrypt_result_label = QLabel()
        self.folder_decrypt_result_label.setWordWrap(True)
        self.folder_decrypt_result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.folder_decrypt_result_label)
        layout.addWidget(self.folder_decrypt_result_label)
        return tab

    # ================================================================== التحديث
    def refresh(self) -> None:
        self.folder_protection.refresh_keys()
        has_signing = populate_signing_combo(self.folder_signer_combo, self.ctx.key_service) > 0
        self.folder_sign_check.setEnabled(has_signing)
        self.folder_signer_combo.setEnabled(has_signing and self.folder_sign_check.isChecked())
        if has_signing:
            self.folder_signer_hint.setText("سيتم توقيع بصمة SHA-256 للحزمة بمفتاحك الخاص Ed25519.")
        elif self.folder_sign_check.isChecked():
            self.folder_sign_check.setChecked(False)
        else:
            self.folder_signer_hint.setText(
                "لتفعيل التوقيع الرقمي افتح خزنة المفاتيح (أو أنشئها) من صفحة «إدارة المفاتيح»."
                if not self.ctx.key_service.is_unlocked
                else "لا يوجد مفتاح Ed25519 في خزنتك. ولّد مفتاحاً من صفحة «إدارة المفاتيح»."
            )
        populate_verify_combo(self.folder_verify_combo, self.ctx.key_service)
        self.folder_unwrap.refresh_keys()

    # ================================================================== تبويب التشفير — أحداث
    def _on_folder_changed(self, path: str) -> None:
        if path and Path(path).is_dir():
            folder = Path(path)
            self.folder_output_edit.setText(str(folder.parent / (folder.name + ".ucsf")))
            self.win.status_message(f"تم اختيار المجلد: {folder.name}")

    def _browse_folder_output(self) -> None:
        current = self.folder_output_edit.text().strip()
        start = str(Path(current).parent) if current else (self.folder_drop.path() or "")
        selected, _ = QFileDialog.getSaveFileName(
            self, "اختر مكان حفظ حزمة المجلد المشفرة", start, "حزم المجلدات المشفرة (*.ucsf)"
        )
        if selected:
            if not selected.lower().endswith(".ucsf"):
                selected += ".ucsf"
            self.folder_output_edit.setText(selected)

    def _on_folder_sign_toggled(self, checked: bool) -> None:
        self.folder_signer_combo.setEnabled(checked and self.folder_signer_combo.count() > 0)

    def _open_encrypt_output(self) -> None:
        if self._last_encrypt_output is not None:
            open_folder(self._last_encrypt_output)

    def _start_folder_encrypt(self) -> None:
        folder = self.folder_drop.path().strip()
        if not folder or not Path(folder).is_dir():
            self._folder_encrypt_fail("اختر مجلداً موجوداً لتشفيره أولاً.")
            return
        ok, message = self.folder_protection.validate()
        if not ok:
            self._folder_encrypt_fail(message)
            return
        signer = None
        if self.folder_sign_check.isChecked():
            key_id = self.folder_signer_combo.currentData()
            if not key_id:
                self._folder_encrypt_fail("اختر مفتاح التوقيع Ed25519 أو ألغِ خيار التوقيع.")
                return
            try:
                signer = self.ctx.key_service.get_signing_key(str(key_id))
            except Exception as exc:  # noqa: BLE001
                self._folder_encrypt_fail(str(exc))
                return
        folder_path = Path(folder)
        output = self.folder_output_edit.text().strip() or str(folder_path.parent / (folder_path.name + ".ucsf"))
        if not output.lower().endswith(".ucsf"):
            output += ".ucsf"
        try:
            Path(output).resolve().relative_to(folder_path.resolve())
            self._folder_encrypt_fail("لا يمكن حفظ الحزمة المشفرة داخل المجلد نفسه؛ اختر مساراً خارجه.")
            return
        except ValueError:
            pass

        password = self.folder_protection.password_value()
        recipient = self.folder_protection.recipient()
        suite = self.folder_alg_combo.currentText()
        params = self.ctx.settings_store.settings.argon_params()
        service = self.ctx.folder_service

        def job(progress=None, cancel_event=None) -> EncryptResult:
            return service.encrypt_folder(
                folder,
                output,
                password=password,
                recipient=recipient,
                suite=suite,
                signer=signer,
                argon_params=params,
                progress=progress,
                cancel_event=cancel_event,
            )

        self.folder_encrypt_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="تشفير المجلد",
            on_success=self._folder_encrypt_done,
            on_error=self._folder_encrypt_fail,
            on_cancelled=lambda: self._folder_cancelled(self.folder_result_label, "التشفير"),
            restore=lambda: self.folder_encrypt_btn.setEnabled(True),
        )

    def _folder_encrypt_done(self, result: EncryptResult) -> None:
        self._last_encrypt_output = result.output_path
        self.folder_open_btn.setVisible(True)
        msg = (
            f"تم تشفير المجلد بنجاح.\n"
            f"المخرجات: {result.output_path}\n"
            f"الخوارزمية: {result.suite} — الطريقة: {'كلمة مرور' if result.wrap_alg == WRAP_PASSWORD else 'مفتاح عام'} — "
            f"التوقيع: {'مُوقّع رقمياً' if result.signed else 'غير موقّع'}\n"
            f"حجم الحزمة: {format_size(result.output_size)} — الزمن: {format_duration(result.elapsed)}"
        )
        set_badge(self.folder_result_label, "ok", msg)
        self.win.notify(f"تم تشفير المجلد: {result.original_name} → {result.output_path.name}", "success")

    def _folder_encrypt_fail(self, message: str) -> None:
        set_badge(self.folder_result_label, "error", message)
        self.win.notify(message, "error")

    # ================================================================== تبويب فك التشفير — أحداث
    def _on_ucsf_changed(self, path: str) -> None:
        self._info = None
        self.folder_decrypt_btn.setEnabled(False)
        self.folder_unwrap.clear()
        clear_badge(self.ucsf_info_label)
        if not path:
            return
        try:
            info = self.ctx.file_service.read_info(path)
        except SecureVaultError as exc:
            set_badge(self.ucsf_info_label, "error", f"تعذّر قراءة الحزمة المشفرة: {exc}")
            self.win.notify(f"تعذّر قراءة الحزمة المشفرة: {exc}", "error")
            return
        except OSError as exc:
            set_badge(self.ucsf_info_label, "error", f"تعذّر فتح الملف: {exc}")
            return
        header = info.header
        if header.kind != "folder":
            set_badge(
                self.ucsf_info_label,
                "warn",
                "هذا الملف ملف مشفر عادي (.ucs) وليس حزمة مجلد. استخدم صفحة «فك تشفير الملفات» لفكه.",
            )
            self.win.notify("الملف المحدد ليس حزمة مجلد؛ استخدم صفحة فك تشفير الملفات.", "warn")
            return
        self._info = info
        meta = header.metadata
        details = (
            f"اسم المجلد الأصلي: {header.original_name or '—'}\n"
            f"عدد الملفات: {meta.get('file_count', '—')} — عدد المجلدات الفرعية: {meta.get('dir_count', '—')}\n"
            f"الحجم الأصلي: {format_size(header.original_size)} — حجم الحزمة: {format_size(info.file_size)}\n"
            f"خوارزمية التشفير: {info.suite_name} — حماية المفتاح: {header.wrap_name}\n"
            f"التوقيع الرقمي المضمن: {'نعم (Ed25519)' if header.is_signed else 'لا'}"
        )
        if header.key_id:
            details += f"\nمعرّف المفتاح المطلوب: {header.key_id}"
        set_badge(self.ucsf_info_label, "info", details)
        self.folder_unwrap.configure(header.wrap_alg, header.key_id)
        if not self.folder_dest_edit.text().strip():
            self.folder_dest_edit.setText(str(Path(path).parent))
        self.folder_decrypt_btn.setEnabled(True)
        self.win.status_message(f"حزمة مجلد جاهزة لفك التشفير: {Path(path).name}")

    def _browse_folder_dest(self) -> None:
        start = self.folder_dest_edit.text().strip() or (
            str(Path(self.ucsf_drop.path()).parent) if self.ucsf_drop.path() else ""
        )
        selected = QFileDialog.getExistingDirectory(self, "اختر مجلد استعادة المجلد", start)
        if selected:
            self.folder_dest_edit.setText(selected)

    def _open_decrypt_output(self) -> None:
        if self._last_decrypt_output is not None:
            open_folder(self._last_decrypt_output)

    def _start_folder_decrypt(self) -> None:
        if self._info is None:
            self._folder_decrypt_fail("اختر حزمة مجلد مشفرة (.ucsf) صالحة أولاً.")
            return
        ok, message = self.folder_unwrap.validate()
        if not ok:
            self._folder_decrypt_fail(message)
            return
        verify_key = None
        verify_id = self.folder_verify_combo.currentData()
        if verify_id:
            try:
                verify_key = self.ctx.key_service.get_verification_key(str(verify_id))
            except Exception as exc:  # noqa: BLE001
                self._folder_decrypt_fail(str(exc))
                return
        source = self.ucsf_drop.path()
        dest_dir = self.folder_dest_edit.text().strip() or str(Path(source).parent)
        password = self.folder_unwrap.password_value()
        private_key = self.folder_unwrap.private_key()
        service = self.ctx.folder_service

        def job(progress=None, cancel_event=None) -> DecryptResult:
            return service.decrypt_folder(
                source,
                dest_dir,
                password=password,
                private_key=private_key,
                verify_key=verify_key,
                progress=progress,
                cancel_event=cancel_event,
            )

        self.folder_decrypt_btn.setEnabled(False)
        self.win.run_task(
            job,
            title="فك تشفير المجلد",
            on_success=self._folder_decrypt_done,
            on_error=self._folder_decrypt_fail,
            on_cancelled=lambda: self._folder_cancelled(self.folder_decrypt_result_label, "فك التشفير"),
            restore=lambda: self.folder_decrypt_btn.setEnabled(True),
        )

    def _folder_decrypt_done(self, result: DecryptResult) -> None:
        self._last_decrypt_output = result.output_path
        self.decrypt_open_btn.setVisible(True)
        sig_text = _SIGNATURE_STATUS_TEXT.get(result.signature_status, result.signature_status)
        msg = (
            f"تم فك تشفير المجلد واستعادته بنجاح.\n"
            f"المجلد المستعاد: {result.output_path}\n"
            f"الحجم المستخرج: {format_size(result.size)} — الزمن: {format_duration(result.elapsed)}\n"
            f"حالة التوقيع: {sig_text}"
        )
        badge_kind = "warn" if result.signature_status == "unverified" else "ok"
        set_badge(self.folder_decrypt_result_label, badge_kind, msg)
        self.win.notify(f"تم استعادة المجلد: {result.output_path.name}", "success")

    def _folder_decrypt_fail(self, message: str) -> None:
        set_badge(self.folder_decrypt_result_label, "error", message)
        self.win.notify(message, "error")

    def _folder_cancelled(self, label: QLabel, what: str) -> None:
        set_badge(label, "warn", f"تم إلغاء عملية {what}.")
        self.win.notify(f"تم إلغاء عملية {what}.", "warn")

    # ================================================================== التفريغ
    def reset_encrypt_tab(self) -> None:
        self.folder_drop.clear()
        self.folder_output_edit.clear()
        self.folder_protection.clear()
        self.folder_sign_check.setChecked(False)
        clear_badge(self.folder_result_label)
        self.folder_open_btn.setVisible(False)
        self._last_encrypt_output = None

    def reset_decrypt_tab(self) -> None:
        self.ucsf_drop.clear()
        self.folder_dest_edit.clear()
        self.folder_unwrap.clear()
        self._info = None
        self._last_decrypt_output = None
        clear_badge(self.ucsf_info_label)
        clear_badge(self.folder_decrypt_result_label)
        self.decrypt_open_btn.setVisible(False)
        self.folder_decrypt_btn.setEnabled(False)
