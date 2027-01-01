"""صفحة الإعدادات: المظهر (فاتح/داكن)، معاملات Argon2id الافتراضية، ومعلومات التطبيق."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ... import __version__
from ...core.errors import ValidationError
from ...core.kdf import (
    DEFAULT_ARGON2_PARAMS,
    MAX_ITERATIONS,
    MAX_MEMORY_KIB,
    MAX_PARALLELISM,
    MIN_ITERATIONS,
    MIN_MEMORY_KIB,
    MIN_PARALLELISM,
    Argon2Params,
)
from ...storage.paths import LOG_FILENAME
from ..helpers import PageHeader, clear_badge, field_label, hint_label, make_card, section_title, set_badge
from ..icons import make_icon
from .base import BasePage


class SettingsPage(BasePage):
    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(win, parent)
        self.body.addWidget(
            PageHeader(
                "settings",
                "الإعدادات",
                "خصّص مظهر التطبيق واضبط المعاملات الافتراضية لاشتقاق المفاتيح من كلمات المرور (Argon2id).",
            )
        )

        # ------------------------------------------------------------ المظهر
        theme_card = make_card()
        theme_layout = QGridLayout(theme_card)
        theme_layout.setContentsMargins(16, 14, 16, 14)
        theme_layout.setVerticalSpacing(8)
        theme_layout.addWidget(section_title("المظهر"), 0, 0, 1, 3)
        self.theme_light = QRadioButton("فاتح (Light)")
        self.theme_dark = QRadioButton("داكن (Dark)")
        for radio in (self.theme_light, self.theme_dark):
            radio.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_light.toggled.connect(self._on_theme_toggled)
        theme_layout.addWidget(self.theme_light, 1, 0)
        theme_layout.addWidget(self.theme_dark, 1, 1)
        theme_layout.setColumnStretch(2, 1)
        theme_layout.addWidget(
            hint_label("يُطبَّق المظهر فوراً على جميع الصفحات ويُحفظ في إعدادات المستخدم."),
            2, 0, 1, 3,
        )
        self.body.addWidget(theme_card)

        # ------------------------------------------------------------ Argon2id
        argon_card = make_card()
        argon_layout = QGridLayout(argon_card)
        argon_layout.setContentsMargins(16, 14, 16, 14)
        argon_layout.setHorizontalSpacing(12)
        argon_layout.setVerticalSpacing(8)
        argon_layout.addWidget(section_title("معاملات Argon2id الافتراضية لحماية الملفات والخزنة"), 0, 0, 1, 4)
        argon_layout.addWidget(
            hint_label(
                "تُستخدم هذه المعاملات عند تشفير الملفات بكلمة مرور وعند إنشاء خزنة المفاتيح. "
                "القيم الافتراضية الموصى بها: 64 ميجابايت ذاكرة، 3 تكرارات، 4 مسارات. "
                "زيادة الذاكرة والتكرارات ترفع مقاومة التخمين مقابل إبطاء العملية."
            ),
            1, 0, 1, 4,
        )

        argon_layout.addWidget(field_label("الذاكرة (ميجابايت):"), 2, 0)
        self.memory_combo = QComboBox()
        for mib in (8, 16, 32, 64, 128, 256, 512, 1024):
            self.memory_combo.addItem(f"{mib} ميجابايت", mib * 1024)
        self.memory_combo.setMinimumWidth(150)
        argon_layout.addWidget(self.memory_combo, 2, 1)

        argon_layout.addWidget(field_label("عدد التكرارات (Iterations):"), 2, 2)
        self.iterations_spin = QSpinBox()
        self.iterations_spin.setRange(MIN_ITERATIONS, MAX_ITERATIONS)
        self.iterations_spin.setFixedWidth(110)
        argon_layout.addWidget(self.iterations_spin, 2, 3)

        argon_layout.addWidget(field_label("التوازي (Parallelism):"), 3, 0)
        self.parallelism_spin = QSpinBox()
        self.parallelism_spin.setRange(MIN_PARALLELISM, MAX_PARALLELISM)
        self.parallelism_spin.setFixedWidth(110)
        argon_layout.addWidget(self.parallelism_spin, 3, 1)

        argon_actions = QHBoxLayout()
        argon_actions.setSpacing(8)
        self.save_btn = QPushButton("حفظ معاملات Argon2id")
        self.save_btn.setProperty("primary", True)
        self.save_btn.setIcon(make_icon("check", "#ffffff"))
        self.save_btn.setIconSize(QSize(18, 18))
        self.save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_btn.clicked.connect(self._save_argon)
        self.reset_btn = QPushButton("استعادة القيم الافتراضية")
        self.reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_btn.clicked.connect(self._reset_argon)
        argon_actions.addWidget(self.save_btn)
        argon_actions.addWidget(self.reset_btn)
        argon_actions.addStretch(1)
        argon_layout.addLayout(argon_actions, 4, 0, 1, 4)

        self.argon_result_label = QLabel()
        self.argon_result_label.setWordWrap(True)
        clear_badge(self.argon_result_label)
        argon_layout.addWidget(self.argon_result_label, 5, 0, 1, 4)
        argon_layout.setColumnStretch(3, 1)
        self.body.addWidget(argon_card)

        # ------------------------------------------------------------ معلومات التطبيق
        info_card = make_card()
        info_layout = QVBoxLayout(info_card)
        info_layout.setContentsMargins(16, 14, 16, 14)
        info_layout.setSpacing(6)
        info_layout.addWidget(section_title("معلومات التطبيق والبيانات"))
        info_layout.addWidget(
            hint_label(
                f"SecureVault إصدار {__version__} — نظام تشفير الملفات والمجلدات وتبادل المفاتيح والتوقيع الرقمي.\n"
                "الخوارزميات: AES-256-GCM و ChaCha20-Poly1305 لتشفير المحتوى، Argon2id لاشتقاق المفاتيح، "
                "X25519 + HKDF-SHA256 و RSA-OAEP لتغليف مفاتيح الجلسة، Ed25519 للتوقيع، SHA-256 للبصمات.\n"
                "لا يتم إرسال أي بيانات إلى الإنترنت؛ جميع العمليات تُنفَّذ محلياً على جهازك."
            )
        )
        self.data_dir_label = QLabel()
        self.data_dir_label.setProperty("role", "mono")
        self.data_dir_label.setWordWrap(True)
        self.data_dir_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        info_layout.addWidget(self.data_dir_label)
        self.body.addWidget(info_card)

        self.add_footer_stretch()
        self.refresh()

    # ================================================================== التحديث
    def refresh(self) -> None:
        settings = self.ctx.settings_store.settings
        self.theme_light.blockSignals(True)
        self.theme_dark.blockSignals(True)
        self.theme_light.setChecked(settings.theme != "dark")
        self.theme_dark.setChecked(settings.theme == "dark")
        self.theme_light.blockSignals(False)
        self.theme_dark.blockSignals(False)

        idx = self.memory_combo.findData(settings.argon_memory_kib)
        if idx < 0:
            self.memory_combo.addItem(f"{settings.argon_memory_kib // 1024} ميجابايت", settings.argon_memory_kib)
            idx = self.memory_combo.count() - 1
        self.memory_combo.setCurrentIndex(idx)
        self.iterations_spin.setValue(settings.argon_iterations)
        self.parallelism_spin.setValue(settings.argon_parallelism)

        self.data_dir_label.setText(
            f"مجلد بيانات التطبيق: {self.ctx.data_dir}\n"
            f"خزنة المفاتيح: {self.ctx.key_service.keystore.path}\n"
            f"المفاتيح العامة: {self.ctx.key_service.public_store.path}\n"
            f"سجل التدقيق: {self.ctx.data_dir / LOG_FILENAME}"
        )

    # ================================================================== المظهر
    def _on_theme_toggled(self, _checked: bool) -> None:
        theme = "dark" if self.theme_dark.isChecked() else "light"
        if theme == self.ctx.settings_store.settings.theme:
            return
        self.ctx.settings_store.update_theme(theme)
        self.win.apply_theme(theme)
        self.win.notify(f"تم تبديل المظهر إلى الوضع {'الداكن' if theme == 'dark' else 'الفاتح'}.", "info")

    # ================================================================== Argon2id
    def _save_argon(self) -> None:
        params = Argon2Params(
            memory_kib=int(self.memory_combo.currentData()),
            iterations=int(self.iterations_spin.value()),
            parallelism=int(self.parallelism_spin.value()),
        )
        try:
            params.validate()
            if not (MIN_MEMORY_KIB <= params.memory_kib <= MAX_MEMORY_KIB):
                raise ValidationError("قيمة الذاكرة خارج النطاق المسموح.")
        except ValidationError as exc:
            set_badge(self.argon_result_label, "error", str(exc))
            return
        self.ctx.settings_store.settings.set_argon_params(params)
        self.ctx.settings_store.save()
        set_badge(
            self.argon_result_label,
            "ok",
            f"تم حفظ معاملات Argon2id: {params.memory_kib // 1024} ميجابايت، {params.iterations} تكرارات، توازي {params.parallelism}.",
        )
        self.win.notify("تم حفظ إعدادات Argon2id.", "success")

    def _reset_argon(self) -> None:
        self.ctx.settings_store.settings.set_argon_params(DEFAULT_ARGON2_PARAMS)
        self.ctx.settings_store.save()
        self.refresh()
        set_badge(self.argon_result_label, "info", "تمت استعادة القيم الافتراضية لمعاملات Argon2id (64 ميجابايت، 3 تكرارات، توازي 4).")
        self.win.notify("تمت استعادة إعدادات Argon2id الافتراضية.", "info")
