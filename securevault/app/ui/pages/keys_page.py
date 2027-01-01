"""صفحة إدارة المفاتيح: إنشاء/فتح الخزنة المشفرة، توليد المفاتيح، التصدير والاستيراد."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...core.errors import SecureVaultError
from ...core.key_material import KEY_ED25519, KEY_RSA, KEY_X25519, RSA_ALLOWED_BITS
from ...util import group_fingerprint, shorten_middle
from ..helpers import PageHeader, clear_badge, field_label, hint_label, make_card, section_title, set_badge
from ..icons import make_icon
from ..widgets.password_field import PasswordField
from .base import BasePage

_KEY_TYPE_LABELS = {
    KEY_X25519: "X25519 — تبادل المفاتيح",
    KEY_ED25519: "Ed25519 — التوقيع الرقمي",
    KEY_RSA: "RSA — تبادل المفاتيح",
}

_KEY_TYPE_SHORT = {
    KEY_X25519: "X25519",
    KEY_ED25519: "Ed25519",
    KEY_RSA: "RSA",
}

_MONO_FONT = "Consolas"


def _ltr(text: str) -> str:
    """يعزل النص اللاتيني (معرّفات، تواريخ، بصمات) باتجاه من اليسار إلى اليمين داخل واجهة RTL."""
    return "\u2066" + text + "\u2069"


def _short_type(record) -> str:
    base = _KEY_TYPE_SHORT.get(record.key_type, record.key_type)
    return f"{base}-{record.bits}" if record.bits else base


def _format_created(value: str) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return value


class _PasswordDialog(QDialog):
    """نافذة إدخال كلمة مرور (مع تأكيد اختياري ومؤشر قوة)."""

    def __init__(self, parent: QWidget, title: str, prompt: str, *, confirm: bool = False, show_meter: bool = False) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(380)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)
        title_label = QLabel(title)
        title_label.setProperty("role", "sectionTitle")
        layout.addWidget(title_label)
        label = QLabel(prompt)
        label.setWordWrap(True)
        layout.addWidget(label)
        self.password = PasswordField("أدخل كلمة المرور", show_meter=show_meter)
        layout.addWidget(self.password)
        self._confirm: PasswordField | None = None
        if confirm:
            self._confirm = PasswordField("أعد إدخال كلمة المرور", show_meter=False)
            layout.addWidget(self._confirm)
        self.error = QLabel()
        self.error.setWordWrap(True)
        clear_badge(self.error)
        layout.addWidget(self.error)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        ok_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
        ok_button.setText("موافق")
        ok_button.setProperty("primary", True)
        cancel_button = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        cancel_button.setText("إلغاء")
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._require_confirm = confirm
        self._result = ""
        self.password.edit.setFocus()

    def _fail(self, message: str) -> None:
        set_badge(self.error, "error", message)

    def _accept(self) -> None:
        value = self.password.text()
        if not value:
            self._fail("أدخل كلمة المرور أولاً.")
            return
        if len(value) < 8:
            self._fail("كلمة المرور قصيرة جداً: استخدم 8 أحرف على الأقل.")
            return
        if self._require_confirm and self._confirm is not None and self._confirm.text() != value:
            self._fail("كلمتا المرور غير متطابقتين.")
            return
        self._result = value
        self.accept()

    @staticmethod
    def ask(parent: QWidget, title: str, prompt: str, *, confirm: bool = False, show_meter: bool = False) -> str | None:
        dialog = _PasswordDialog(parent, title, prompt, confirm=confirm, show_meter=show_meter)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            return dialog._result
        return None


class KeysPage(BasePage):
    def __init__(self, win, parent: QWidget | None = None) -> None:
        super().__init__(win, parent)

        self.body.addWidget(
            PageHeader(
                "key",
                "إدارة المفاتيح",
                "أنشئ خزنة مفاتيح مشفرة بكلمة مرور رئيسية (Argon2id + AES-256-GCM) لتوليد مفاتيح X25519 و Ed25519 و RSA وحفظها بأمان، مع تصدير المفاتيح العامة واستيرادها.",
            )
        )

        # ------------------------------------------------------------ حالة الخزنة
        self._status_card = make_card()
        self._status_layout = QVBoxLayout(self._status_card)
        self._status_layout.setContentsMargins(16, 14, 16, 14)
        self._status_layout.setSpacing(8)
        self._status_layout.addWidget(section_title("خزنة المفاتيح المشفرة"))
        self.keystore_label = QLabel()
        self.keystore_label.setWordWrap(True)
        self._status_layout.addWidget(self.keystore_label)
        self._build_keystore_forms()
        self.body.addWidget(self._status_card)

        # ------------------------------------------------------------ مفاتيحي الخاصة
        own_card = make_card()
        own_layout = QVBoxLayout(own_card)
        own_layout.setContentsMargins(16, 14, 16, 14)
        own_layout.setSpacing(10)
        own_layout.addWidget(section_title("مفاتيحي الخاصة (داخل الخزنة المشفرة)"))
        own_layout.addWidget(
            hint_label(
                "تُستخدم مفاتيح X25519/RSA لفك تشفير الملفات المرسلة إليك، ومفتاح Ed25519 للتوقيع والتحقق. "
                "لا تُصدَّر المفاتيح الخاصة إلا بصيغة PEM مشفّرة بكلمة مرور."
            )
        )

        gen_grid = QGridLayout()
        gen_grid.setHorizontalSpacing(10)
        gen_grid.setVerticalSpacing(8)
        gen_grid.addWidget(field_label("نوع المفتاح:"), 0, 0)
        self.key_type_combo = QComboBox()
        for key_type in (KEY_X25519, KEY_ED25519, KEY_RSA):
            self.key_type_combo.addItem(_KEY_TYPE_LABELS[key_type], key_type)
        self.key_type_combo.setMinimumWidth(210)
        self.key_type_combo.currentIndexChanged.connect(self._on_type_changed)
        gen_grid.addWidget(self.key_type_combo, 0, 1)
        gen_grid.addWidget(field_label("اسم/وصف المفتاح:"), 0, 2)
        self.key_label_edit = _make_line_edit("مثال: مفتاح العمل 2027")
        gen_grid.addWidget(self.key_label_edit, 0, 3)
        gen_grid.addWidget(field_label("حجم RSA (بت):"), 1, 0)
        self.rsa_bits_combo = QComboBox()
        for bits in RSA_ALLOWED_BITS:
            self.rsa_bits_combo.addItem(str(bits), bits)
        self.rsa_bits_combo.setFixedWidth(120)
        self.rsa_bits_combo.setEnabled(False)
        gen_grid.addWidget(self.rsa_bits_combo, 1, 1, Qt.AlignmentFlag.AlignRight)
        self.generate_btn = QPushButton("توليد زوج مفاتيح جديد")
        self.generate_btn.setProperty("primary", True)
        self.generate_btn.setIcon(make_icon("key", "#ffffff"))
        self.generate_btn.setIconSize(QSize(18, 18))
        self.generate_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.generate_btn.clicked.connect(self._generate_key)
        gen_grid.addWidget(self.generate_btn, 1, 2, 1, 2, Qt.AlignmentFlag.AlignLeft)
        gen_grid.setColumnStretch(1, 1)
        gen_grid.setColumnStretch(3, 1)
        own_layout.addLayout(gen_grid)

        self.own_table = QTableWidget(0, 5)
        self.own_table.setHorizontalHeaderLabels(["الاسم/الوصف", "النوع", "المعرّف", "أُنشئ في (UTC)", "بصمة SHA-256"])
        _prepare_table(self.own_table)
        self.own_table.itemSelectionChanged.connect(self._on_own_selection_changed)
        own_layout.addWidget(self.own_table)
        self.own_empty_label = hint_label("")
        own_layout.addWidget(self.own_empty_label)

        own_actions = QHBoxLayout()
        own_actions.setSpacing(8)
        self.export_pub_btn = QPushButton("تصدير المفتاح العام (.pub)")
        self.export_pub_btn.setIcon(make_icon("download", "#3b82f6"))
        self.export_pub_btn.setIconSize(QSize(16, 16))
        self.export_pub_btn.clicked.connect(self._export_public)
        self.export_priv_btn = QPushButton("تصدير المفتاح الخاص (PEM مشفّر)")
        self.export_priv_btn.setIcon(make_icon("download", "#3b82f6"))
        self.export_priv_btn.setIconSize(QSize(16, 16))
        self.export_priv_btn.clicked.connect(self._export_private)
        self.delete_own_btn = QPushButton("حذف المفتاح")
        self.delete_own_btn.setProperty("danger", True)
        self.delete_own_btn.clicked.connect(self._delete_own_key)
        for btn in (self.export_pub_btn, self.export_priv_btn, self.delete_own_btn):
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setEnabled(False)
        own_actions.addWidget(self.export_pub_btn)
        own_actions.addWidget(self.export_priv_btn)
        own_actions.addStretch(1)
        own_actions.addWidget(self.delete_own_btn)
        own_layout.addLayout(own_actions)

        self.own_fingerprint_label = QLabel()
        self.own_fingerprint_label.setProperty("role", "mono")
        self.own_fingerprint_label.setWordWrap(True)
        self.own_fingerprint_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.own_fingerprint_label.setVisible(False)
        own_layout.addWidget(self.own_fingerprint_label)
        self.body.addWidget(own_card)

        # ------------------------------------------------------------ المفاتيح العامة المستوردة
        pub_card = make_card()
        pub_layout = QVBoxLayout(pub_card)
        pub_layout.setContentsMargins(16, 14, 16, 14)
        pub_layout.setSpacing(10)
        pub_layout.addWidget(section_title("المفاتيح العامة المستوردة (مفاتيح الآخرين)"))
        pub_layout.addWidget(
            hint_label(
                "استورد ملفات المفاتيح العامة (.pub) المرسلة إليك لتشفير الملفات لمستلمها أو للتحقق من توقيعاته. "
                "تحقّق دائماً من بصمة SHA-256 عبر قناة مستقلة قبل الوثوق بالمفتاح."
            )
        )
        self.pub_table = QTableWidget(0, 5)
        self.pub_table.setHorizontalHeaderLabels(["الاسم/الوصف", "النوع", "المعرّف", "أُنشئ في (UTC)", "بصمة SHA-256"])
        _prepare_table(self.pub_table)
        self.pub_table.itemSelectionChanged.connect(self._on_pub_selection_changed)
        pub_layout.addWidget(self.pub_table)
        self.pub_empty_label = hint_label("")
        pub_layout.addWidget(self.pub_empty_label)

        pub_actions = QHBoxLayout()
        pub_actions.setSpacing(8)
        import_btn = QPushButton("استيراد ملف مفتاح عام (.pub)")
        import_btn.setProperty("primary", True)
        import_btn.setIcon(make_icon("upload", "#ffffff"))
        import_btn.setIconSize(QSize(18, 18))
        import_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        import_btn.clicked.connect(self._import_public)
        self.remove_pub_btn = QPushButton("إزالة المفتاح من المخزن")
        self.remove_pub_btn.setProperty("danger", True)
        self.remove_pub_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove_pub_btn.clicked.connect(self._remove_public)
        self.remove_pub_btn.setEnabled(False)
        pub_actions.addWidget(import_btn)
        pub_actions.addStretch(1)
        pub_actions.addWidget(self.remove_pub_btn)
        pub_layout.addLayout(pub_actions)

        self.pub_fingerprint_label = QLabel()
        self.pub_fingerprint_label.setProperty("role", "mono")
        self.pub_fingerprint_label.setWordWrap(True)
        self.pub_fingerprint_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.pub_fingerprint_label.setVisible(False)
        pub_layout.addWidget(self.pub_fingerprint_label)
        self.body.addWidget(pub_card)

        # ------------------------------------------------------------ نتيجة العملية
        self.result_label = QLabel()
        self.result_label.setWordWrap(True)
        self.result_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        clear_badge(self.result_label)
        self.body.addWidget(self.result_label)
        self.add_footer_stretch()

        self._own_ids: list[str] = []
        self._pub_ids: list[str] = []
        self.refresh()

    # ================================================================== نماذج الخزنة
    def _build_keystore_forms(self) -> None:
        # نموذج الإنشاء
        self.create_box = QWidget()
        create_layout = QVBoxLayout(self.create_box)
        create_layout.setContentsMargins(0, 0, 0, 0)
        create_layout.setSpacing(6)
        create_layout.addWidget(
            hint_label(
                "لا توجد خزنة مفاتيح بعد. أنشئ خزنة جديدة بكلمة مرور رئيسية قوية (لا يمكن استعادة مفاتيحك إن نسيتها)."
            )
        )
        self.create_password = PasswordField("كلمة المرور الرئيسية الجديدة")
        self.create_confirm = PasswordField("أعد إدخال كلمة المرور الرئيسية", show_meter=False)
        create_layout.addWidget(self.create_password)
        create_layout.addWidget(self.create_confirm)
        self.create_btn = QPushButton("إنشاء الخزنة المشفرة")
        self.create_btn.setProperty("primary", True)
        self.create_btn.setIcon(make_icon("key", "#ffffff"))
        self.create_btn.setIconSize(QSize(18, 18))
        self.create_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.create_btn.clicked.connect(self._create_keystore)
        create_layout.addWidget(self.create_btn, 0, Qt.AlignmentFlag.AlignLeft)
        self._status_layout.addWidget(self.create_box)

        # نموذج الفتح
        self.unlock_box = QWidget()
        unlock_layout = QVBoxLayout(self.unlock_box)
        unlock_layout.setContentsMargins(0, 0, 0, 0)
        unlock_layout.setSpacing(6)
        unlock_layout.addWidget(hint_label("خزنة المفاتيح مقفلة. أدخل كلمة المرور الرئيسية لفتحها."))
        self.unlock_password = PasswordField("كلمة المرور الرئيسية", show_meter=False)
        self.unlock_password.edit.returnPressed.connect(self._unlock_keystore)
        unlock_layout.addWidget(self.unlock_password)
        self.unlock_btn = QPushButton("فتح الخزنة")
        self.unlock_btn.setProperty("primary", True)
        self.unlock_btn.setIcon(make_icon("decrypt", "#ffffff"))
        self.unlock_btn.setIconSize(QSize(18, 18))
        self.unlock_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.unlock_btn.clicked.connect(self._unlock_keystore)
        unlock_layout.addWidget(self.unlock_btn, 0, Qt.AlignmentFlag.AlignLeft)
        self._status_layout.addWidget(self.unlock_box)

        # شريط الخزنة المفتوحة
        self.unlocked_box = QWidget()
        unlocked_layout = QHBoxLayout(self.unlocked_box)
        unlocked_layout.setContentsMargins(0, 0, 0, 0)
        unlocked_layout.setSpacing(8)
        self.lock_btn = QPushButton("قفل الخزنة")
        self.lock_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lock_btn.clicked.connect(self._lock_keystore)
        self.change_pwd_btn = QPushButton("تغيير كلمة المرور الرئيسية")
        self.change_pwd_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.change_pwd_btn.clicked.connect(self._change_master_password)
        unlocked_layout.addWidget(self.lock_btn)
        unlocked_layout.addWidget(self.change_pwd_btn)
        unlocked_layout.addStretch(1)
        self._status_layout.addWidget(self.unlocked_box)

    # ================================================================== التحديث
    def refresh(self) -> None:
        key_service = self.ctx.key_service
        exists = key_service.keystore_exists
        unlocked = key_service.is_unlocked
        self.create_box.setVisible(not exists)
        self.unlock_box.setVisible(exists and not unlocked)
        self.unlocked_box.setVisible(unlocked)

        if not exists:
            set_badge(
                self.keystore_label,
                "warn",
                "الحالة: لا توجد خزنة مفاتيح بعد — أنشئ خزنة جديدة بكلمة مرور رئيسية.",
            )
        elif unlocked:
            count = len(key_service.list_own_keys())
            set_badge(
                self.keystore_label,
                "ok",
                f"الحالة: الخزنة مفتوحة ومُفكَّكة في الذاكرة — تحتوي على {count} مفتاح. "
                f"الموقع: {key_service.keystore.path}",
            )
        else:
            set_badge(
                self.keystore_label,
                "info",
                f"الحالة: الخزنة مقفلة ({key_service.keystore.path}). افتحها بكلمة المرور الرئيسية للوصول إلى مفاتيحك.",
            )

        self._refresh_own_table()
        self._refresh_pub_table()
        self._update_buttons()

    def _refresh_own_table(self) -> None:
        self._own_ids = []
        self.own_table.setRowCount(0)
        unlocked = self.ctx.key_service.is_unlocked
        if not unlocked:
            self.own_empty_label.setText(
                "خزنة المفاتيح مقفلة. افتحها لعرض مفاتيحك الخاصة أو توليد مفاتيح جديدة."
            )
            self.own_empty_label.setVisible(True)
            return
        records = self.ctx.key_service.list_own_keys()
        self._fill_key_table(self.own_table, self._own_ids, records)
        self.own_empty_label.setText(
            "لا توجد مفاتيح خاصة بعد. اختر نوع المفتاح واسمه ثم اضغط «توليد زوج مفاتيح جديد»."
        )
        self.own_empty_label.setVisible(self.own_table.rowCount() == 0)

    def _refresh_pub_table(self) -> None:
        self._pub_ids = []
        self.pub_table.setRowCount(0)
        records = self.ctx.key_service.list_public_keys()
        self._fill_key_table(self.pub_table, self._pub_ids, records)
        self.pub_empty_label.setText(
            "لا توجد مفاتيح عامة مستوردة بعد. استورد ملف مفتاح عام (.pub) وصله من أحد المستلمين أو المُوقّعين."
        )
        self.pub_empty_label.setVisible(self.pub_table.rowCount() == 0)

    def _fill_key_table(self, table: QTableWidget, ids: list[str], records) -> None:
        table.setRowCount(0)
        for row, record in enumerate(records):
            table.insertRow(row)
            full_fingerprint = group_fingerprint(record.fingerprint)
            values = [
                record.label or "—",
                _short_type(record),
                _ltr(record.key_id),
                _ltr(_format_created(record.created_at)),
                _ltr(shorten_middle(record.fingerprint.upper(), 10, 8)),
            ]
            tooltips = [
                f"الاسم/الوصف: {record.label or '—'}",
                _KEY_TYPE_LABELS.get(record.key_type, record.key_type) + (f" ({record.bits} بت)" if record.bits else ""),
                "معرّف المفتاح (مشتق من أول 16 خانة من بصمة SHA-256)",
                f"تاريخ الإنشاء (UTC): {record.created_at or '—'}",
                f"بصمة SHA-256 الكاملة:\n{full_fingerprint}",
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                item.setToolTip(tooltips[col])
                if col in (2, 4):
                    font = QFont(_MONO_FONT)
                    font.setPointSizeF(8.5 if col == 4 else 9.0)
                    item.setFont(font)
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                elif col in (1, 3):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                table.setItem(row, col, item)
            ids.append(record.key_id)

    def _selected_own_id(self) -> str:
        row = self.own_table.currentRow()
        if 0 <= row < len(self._own_ids):
            return self._own_ids[row]
        return ""

    def _selected_pub_id(self) -> str:
        row = self.pub_table.currentRow()
        if 0 <= row < len(self._pub_ids):
            return self._pub_ids[row]
        return ""

    def _update_buttons(self) -> None:
        unlocked = self.ctx.key_service.is_unlocked
        self.generate_btn.setEnabled(unlocked)
        self.key_type_combo.setEnabled(unlocked)
        self.key_label_edit.setEnabled(unlocked)
        has_sel = bool(self._selected_own_id())
        self.export_pub_btn.setEnabled(unlocked and has_sel)
        self.export_priv_btn.setEnabled(unlocked and has_sel)
        self.delete_own_btn.setEnabled(unlocked and has_sel)
        self.remove_pub_btn.setEnabled(bool(self._selected_pub_id()))

    def _on_own_selection_changed(self) -> None:
        self._update_buttons()
        key_id = self._selected_own_id()
        if not key_id:
            self.own_fingerprint_label.setVisible(False)
            return
        try:
            record = next((r for r in self.ctx.key_service.list_own_keys() if r.key_id == key_id), None)
        except SecureVaultError:
            record = None
        if record is not None:
            self.own_fingerprint_label.setText(
                f"بصمة SHA-256 للمفتاح ({record.key_id}):\n{group_fingerprint(record.fingerprint)}"
            )
            self.own_fingerprint_label.setVisible(True)

    def _on_pub_selection_changed(self) -> None:
        self._update_buttons()
        key_id = self._selected_pub_id()
        if not key_id:
            self.pub_fingerprint_label.setVisible(False)
            return
        record = next((r for r in self.ctx.key_service.list_public_keys() if r.key_id == key_id), None)
        if record is not None:
            self.pub_fingerprint_label.setText(
                f"بصمة SHA-256 للمفتاح ({record.key_id}):\n{group_fingerprint(record.fingerprint)}"
            )
            self.pub_fingerprint_label.setVisible(True)

    def _on_type_changed(self, *_) -> None:
        self.rsa_bits_combo.setEnabled(self.key_type_combo.currentData() == KEY_RSA)

    # ================================================================== الخزنة
    def _create_keystore(self) -> None:
        password = self.create_password.text()
        if len(password) < 8:
            self._fail("كلمة المرور الرئيسية قصيرة جداً: استخدم 8 أحرف على الأقل (يُفضّل 12 فأكثر مع رموز وأرقام).")
            return
        if password != self.create_confirm.text():
            self._fail("كلمتا المرور الرئيسيتان غير متطابقتين.")
            return
        params = self.ctx.settings_store.settings.argon_params()
        self.create_btn.setEnabled(False)
        self.win.run_task(
            lambda progress=None, cancel_event=None: self._do_create(password, params, progress),
            title="إنشاء خزنة المفاتيح",
            on_success=self._after_keystore_change,
            on_error=self._fail,
            restore=lambda: self.create_btn.setEnabled(True),
        )

    def _do_create(self, password: str, params, progress) -> str:
        if progress:
            progress(20.0, "اشتقاق مفتاح الخزنة عبر Argon2id...")
        self.ctx.key_service.create_keystore(password, params)
        if progress:
            progress(100.0, "تم إنشاء الخزنة المشفرة.")
        return "created"

    def _unlock_keystore(self) -> None:
        password = self.unlock_password.text()
        if not password:
            self._fail("أدخل كلمة المرور الرئيسية لفتح الخزنة.")
            return
        self.unlock_btn.setEnabled(False)
        self.win.run_task(
            lambda progress=None, cancel_event=None: self._do_unlock(password, progress),
            title="فتح خزنة المفاتيح",
            on_success=self._after_unlock,
            on_error=self._unlock_failed,
            restore=lambda: self.unlock_btn.setEnabled(True),
        )

    def _do_unlock(self, password: str, progress) -> str:
        if progress:
            progress(20.0, "التحقق من كلمة المرور الرئيسية (Argon2id)...")
        self.ctx.key_service.unlock(password)
        if progress:
            progress(100.0, "تم فتح الخزنة.")
        return "unlocked"

    def _after_unlock(self, _result) -> None:
        self.unlock_password.clear()
        set_badge(self.result_label, "ok", "تم فتح خزنة المفاتيح بنجاح.")
        self.win.notify("تم فتح خزنة المفاتيح.", "success")
        self.win.on_keystore_changed()

    def _unlock_failed(self, message: str) -> None:
        self.unlock_password.clear()
        self._fail(message)

    def _lock_keystore(self) -> None:
        self.ctx.key_service.lock()
        set_badge(self.result_label, "info", "تم قفل خزنة المفاتيح وإزالة المفاتيح من الذاكرة.")
        self.win.notify("تم قفل خزنة المفاتيح.", "info")
        self.win.on_keystore_changed()

    def _after_keystore_change(self, _result) -> None:
        self.create_password.clear()
        self.create_confirm.clear()
        set_badge(self.result_label, "ok", "تم إنشاء خزنة المفاتيح المشفرة بنجاح. يمكنك الآن توليد المفاتيح.")
        self.win.notify("تم إنشاء خزنة المفاتيح المشفرة.", "success")
        self.win.on_keystore_changed()

    def _change_master_password(self) -> None:
        old = _PasswordDialog.ask(self, "تغيير كلمة المرور الرئيسية", "أدخل كلمة المرور الرئيسية الحالية:")
        if old is None:
            return
        new = _PasswordDialog.ask(
            self, "تغيير كلمة المرور الرئيسية", "أدخل كلمة المرور الرئيسية الجديدة:", confirm=True, show_meter=True
        )
        if new is None:
            return
        if new == old:
            self._fail("كلمة المرور الجديدة مطابقة للحالية؛ اختر كلمة مرور مختلفة.")
            return
        self.win.run_task(
            lambda progress=None, cancel_event=None: self._do_change_password(old, new, progress),
            title="تغيير كلمة المرور الرئيسية",
            on_success=lambda _r: self._change_password_done(),
            on_error=self._fail,
        )

    def _do_change_password(self, old: str, new: str, progress) -> str:
        if progress:
            progress(20.0, "التحقق من كلمة المرور الحالية...")
        self.ctx.key_service.change_master_password(old, new)
        if progress:
            progress(100.0, "تم تغيير كلمة المرور الرئيسية.")
        return "changed"

    def _change_password_done(self) -> None:
        set_badge(self.result_label, "ok", "تم تغيير كلمة المرور الرئيسية وإعادة تشفير الخزنة بنجاح.")
        self.win.notify("تم تغيير كلمة المرور الرئيسية.", "success")

    # ================================================================== توليد المفاتيح
    def _generate_key(self) -> None:
        if not self.ctx.key_service.is_unlocked:
            self._fail("افتح خزنة المفاتيح أولاً.")
            return
        key_type = self.key_type_combo.currentData()
        label = self.key_label_edit.text().strip()
        rsa_bits = int(self.rsa_bits_combo.currentData() or 3072)
        self.generate_btn.setEnabled(False)
        self.win.run_task(
            lambda progress=None, cancel_event=None: self._do_generate(key_type, label, rsa_bits, progress),
            title="توليد زوج مفاتيح",
            on_success=self._generated,
            on_error=self._fail,
            restore=lambda: self._update_buttons(),
        )

    def _do_generate(self, key_type: str, label: str, rsa_bits: int, progress):
        if progress:
            progress(30.0, "توليد زوج المفاتيح...")
        record = self.ctx.key_service.generate_key(key_type, label, rsa_bits)
        if progress:
            progress(100.0, "تم توليد المفتاح وحفظه في الخزنة.")
        return record

    def _generated(self, record) -> None:
        self.key_label_edit.clear()
        msg = (
            f"تم توليد زوج مفاتيح {record.key_type} وحفظه في الخزنة المشفرة.\n"
            f"الاسم: {record.label} — المعرّف: {record.key_id}\n"
            f"بصمة SHA-256: {group_fingerprint(record.fingerprint)}"
        )
        set_badge(self.result_label, "ok", msg)
        self.win.notify(f"تم توليد مفتاح {record.key_type}: {record.label}", "success")
        self.win.on_keys_changed()

    # ================================================================== التصدير والاستيراد
    def _export_public(self) -> None:
        key_id = self._selected_own_id()
        if not key_id:
            self._fail("اختر مفتاحاً من جدول مفاتيحك أولاً.")
            return
        selected, _ = QFileDialog.getSaveFileName(
            self, "تصدير المفتاح العام", f"{key_id}.pub", "ملفات المفاتيح العامة (*.pub)"
        )
        if not selected:
            return
        if not selected.lower().endswith(".pub"):
            selected += ".pub"
        try:
            path = self.ctx.key_service.export_public_key(key_id, selected)
        except (SecureVaultError, OSError) as exc:
            self._fail(str(exc))
            return
        set_badge(self.result_label, "ok", f"تم تصدير المفتاح العام إلى:\n{path}\nيمكنك مشاركته مع الآخرين بأمان.")
        self.win.notify(f"تم تصدير المفتاح العام: {Path(path).name}", "success")

    def _export_private(self) -> None:
        key_id = self._selected_own_id()
        if not key_id:
            self._fail("اختر مفتاحاً من جدول مفاتيحك أولاً.")
            return
        password = _PasswordDialog.ask(
            self,
            "تصدير المفتاح الخاص",
            "أدخل كلمة مرور لتشفير المفتاح الخاص المصدَّر (PEM مشفّر). لن يُصدَّر المفتاح الخاص بدون تشفير.",
            confirm=True,
            show_meter=True,
        )
        if password is None:
            return
        selected, _ = QFileDialog.getSaveFileName(
            self, "تصدير المفتاح الخاص المشفّر", f"{key_id}-private.pem", "مفاتيح PEM مشفرة (*.pem)"
        )
        if not selected:
            return
        if not selected.lower().endswith(".pem"):
            selected += ".pem"
        try:
            path = self.ctx.key_service.export_private_key(key_id, password, selected)
        except (SecureVaultError, OSError) as exc:
            self._fail(str(exc))
            return
        set_badge(
            self.result_label,
            "warn",
            f"تم تصدير المفتاح الخاص بصيغة PEM مشفّرة بكلمة المرور إلى:\n{path}\nاحفظ الملف وكلمة مروره في مكان آمن ولا تشاركه مع أحد.",
        )
        self.win.notify(f"تم تصدير المفتاح الخاص المشفّر: {Path(path).name}", "warn")

    def _delete_own_key(self) -> None:
        key_id = self._selected_own_id()
        if not key_id:
            return
        answer = QMessageBox.question(
            self,
            "تأكيد حذف المفتاح",
            "سيتم حذف المفتاح الخاص والعام من الخزنة نهائياً، ولن تتمكن من فك تشفير الملفات المرتبطة به.\nهل تريد المتابعة؟",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.ctx.key_service.delete_own_key(key_id)
        except SecureVaultError as exc:
            self._fail(str(exc))
            return
        set_badge(self.result_label, "info", "تم حذف المفتاح من الخزنة.")
        self.win.notify("تم حذف المفتاح من الخزنة.", "info")
        self.win.on_keys_changed()

    def _import_public(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self, "استيراد مفتاح عام", "", "ملفات المفاتيح العامة (*.pub);;كل الملفات (*.*)"
        )
        if not selected:
            return
        try:
            record = self.ctx.key_service.import_public_key_file(selected)
        except SecureVaultError as exc:
            self._fail(str(exc))
            return
        confirm_text = (
            "تحقّق من بصمة المفتاح عبر قناة مستقلة قبل إضافته:\n\n"
            f"النوع: {_KEY_TYPE_LABELS.get(record.key_type, record.key_type)}\n"
            f"الاسم: {record.label or '—'}\n"
            f"المعرّف: {record.key_id}\n"
            f"بصمة SHA-256:\n{group_fingerprint(record.fingerprint)}\n\n"
            "هل تريد إضافة هذا المفتاح العام إلى مخزنك؟"
        )
        answer = QMessageBox.question(
            self,
            "تأكيد استيراد المفتاح العام",
            confirm_text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            set_badge(self.result_label, "info", "تم إلغاء استيراد المفتاح العام.")
            return
        try:
            self.ctx.key_service.add_public_key(record)
        except SecureVaultError as exc:
            self._fail(str(exc))
            return
        set_badge(
            self.result_label,
            "ok",
            f"تم استيراد المفتاح العام ({record.label or record.key_id}) بنجاح.\nبصمة SHA-256: {group_fingerprint(record.fingerprint)}",
        )
        self.win.notify(f"تم استيراد المفتاح العام: {record.label or record.key_id}", "success")
        self.win.on_keys_changed()

    def _remove_public(self) -> None:
        key_id = self._selected_pub_id()
        if not key_id:
            return
        answer = QMessageBox.question(
            self,
            "تأكيد الإزالة",
            "سيتم إزالة المفتاح العام المحدد من مخزن المفاتيح. هل تريد المتابعة؟",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.ctx.key_service.remove_public_key(key_id)
        except SecureVaultError as exc:
            self._fail(str(exc))
            return
        set_badge(self.result_label, "info", "تمت إزالة المفتاح العام من المخزن.")
        self.win.notify("تمت إزالة المفتاح العام من المخزن.", "info")
        self.win.on_keys_changed()

    def _fail(self, message: str) -> None:
        set_badge(self.result_label, "error", message)
        self.win.notify(message, "error")


def _prepare_table(table: QTableWidget) -> None:
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.setWordWrap(False)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(36)
    table.setMinimumHeight(150)
    header = table.horizontalHeader()
    header.setHighlightSections(False)
    header.setStretchLastSection(False)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
    header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
    header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
    header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
    header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
    table.setColumnWidth(4, 176)


def _make_line_edit(placeholder: str) -> QLineEdit:
    edit = QLineEdit()
    edit.setPlaceholderText(placeholder)
    edit.setMaxLength(80)
    return edit
