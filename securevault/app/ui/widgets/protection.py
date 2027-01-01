"""عناصر اختيار الحماية: التشفير بكلمة مرور أو بمفتاح عام، وفك التشفير بالمفتاح المناسب."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ...core.file_format import WRAP_PASSWORD, WRAP_RSA_OAEP, WRAP_X25519
from ...core.key_material import KEY_ED25519, KEY_RSA, KEY_X25519
from ...services.common import PrivateKeyRef, PublicKeyRef
from ...services.key_service import KeyService
from ...util import group_fingerprint, shorten_middle
from ..helpers import hint_label
from .password_field import PasswordField


def _format_key_label(record) -> str:
    name = record.label or record.key_id
    return f"{name} — {record.key_type}"


class ProtectionSelector(QWidget):
    """اختيار حماية الحزمة عند التشفير: كلمة مرور (Argon2id) أو مفتاح عام لمستلم."""

    changed = Signal()

    def __init__(self, key_service: KeyService, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._keys = key_service
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        mode_row = QHBoxLayout()
        mode_row.setSpacing(18)
        self.rb_password = QRadioButton("كلمة مرور (Argon2id)")
        self.rb_key = QRadioButton("مفتاح عام لمستلم (X25519 / RSA)")
        for radio in (self.rb_password, self.rb_key):
            radio.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rb_password.setChecked(True)
        mode_row.addWidget(self.rb_password)
        mode_row.addWidget(self.rb_key)
        mode_row.addStretch(1)
        layout.addLayout(mode_row)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack)

        # ------------------------------- صفحة كلمة المرور
        password_page = QWidget()
        pw_layout = QVBoxLayout(password_page)
        pw_layout.setContentsMargins(0, 0, 0, 0)
        pw_layout.setSpacing(6)
        self.password = PasswordField("أدخل كلمة مرور قوية لحماية الملف...")
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm.setPlaceholderText("أعد إدخال كلمة المرور للتأكيد")
        self.confirm.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        pw_layout.addWidget(self.password)
        pw_layout.addWidget(self.confirm)
        pw_layout.addWidget(
            hint_label("تُشتق الحماية من كلمة المرور عبر Argon2id. احفظ كلمة المرور في مكان آمن؛ فقدانها يعني فقدان الملف.")
        )
        self.stack.addWidget(password_page)

        # ------------------------------- صفحة المفتاح العام
        key_page = QWidget()
        key_layout = QVBoxLayout(key_page)
        key_layout.setContentsMargins(0, 0, 0, 0)
        key_layout.setSpacing(6)
        key_row = QHBoxLayout()
        key_row.setSpacing(6)
        self.recipient_combo = QComboBox()
        self.recipient_combo.setMinimumWidth(260)
        self.refresh_button = QPushButton("تحديث القائمة")
        self.refresh_button.setProperty("flat", True)
        self.refresh_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_button.clicked.connect(self.refresh_keys)
        key_row.addWidget(self.recipient_combo, 1)
        key_row.addWidget(self.refresh_button, 0)
        key_layout.addLayout(key_row)
        self.recipient_info = hint_label("اختر المفتاح العام للمستلم. تحقق من بصمة المفتاح عبر قناة مستقلة قبل الاعتماد عليه.")
        key_layout.addWidget(self.recipient_info)
        self.stack.addWidget(key_page)

        self.rb_password.toggled.connect(self._on_mode_changed)
        self.recipient_combo.currentIndexChanged.connect(self._on_recipient_changed)
        self.password.textChanged.connect(lambda _: self.changed.emit())

        self.refresh_keys()

    # ------------------------------------------------------------------ الحالة
    def mode(self) -> str:
        return "password" if self.rb_password.isChecked() else "key"

    def password_value(self) -> str | None:
        return self.password.text() if self.mode() == "password" else None

    def recipient(self) -> PublicKeyRef | None:
        if self.mode() != "key":
            return None
        data = self.recipient_combo.currentData()
        return data if isinstance(data, PublicKeyRef) else None

    def refresh_keys(self, *_, preserve: str | None = None) -> None:
        current = preserve or (self.recipient().key_id if self.recipient() is not None else "")
        self.recipient_combo.blockSignals(True)
        self.recipient_combo.clear()
        refs = self._keys.list_public_refs((KEY_X25519, KEY_RSA))
        for ref in refs:
            self.recipient_combo.addItem(ref.display_name, ref)
        if current:
            for idx in range(self.recipient_combo.count()):
                ref = self.recipient_combo.itemData(idx)
                if isinstance(ref, PublicKeyRef) and ref.key_id == current:
                    self.recipient_combo.setCurrentIndex(idx)
                    break
        self.recipient_combo.blockSignals(False)
        self._on_recipient_changed()

    def _on_mode_changed(self, checked: bool) -> None:
        self.stack.setCurrentIndex(0 if self.rb_password.isChecked() else 1)
        self.changed.emit()

    def _on_recipient_changed(self, *_) -> None:
        ref = self.recipient()
        if ref is None:
            self.recipient_info.setText(
                "لا توجد مفاتيح عامة متاحة. ولّد مفتاح X25519 أو RSA من صفحة «إدارة المفاتيح» أو استورد ملف مفتاح عام (.pub)."
            )
        else:
            fp = group_fingerprint(ref.fingerprint)
            self.recipient_info.setText(
                f"بصمة SHA-256 للمفتاح المختار:\n{fp}"
            )
        self.changed.emit()

    # ------------------------------------------------------------------ التحقق
    def validate(self) -> tuple[bool, str]:
        if self.mode() == "password":
            pwd = self.password.text()
            if not pwd:
                return False, "أدخل كلمة مرور لحماية الملف."
            if len(pwd) < 8:
                return False, "كلمة المرور قصيرة جداً: استخدم 8 أحرف على الأقل (يُفضّل 12 فأكثر)."
            if pwd != self.confirm.text():
                return False, "كلمتا المرور غير متطابقتين."
            return True, ""
        if self.recipient() is None:
            return False, "اختر مفتاحاً عاماً للمستلم، أو ولّد/استورد مفتاحاً أولاً."
        return True, ""

    def clear(self) -> None:
        self.password.clear()
        self.confirm.clear()


class UnwrapSelector(QWidget):
    """اختيار وسيلة فك تغليف مفتاح الجلسة عند فك التشفير حسب نوع الحماية في الترويسة."""

    changed = Signal()

    def __init__(self, key_service: KeyService, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._keys = key_service
        self._wrap_alg: int | None = None
        self._key_id = ""
        self._required_type = ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self.hint = hint_label("ستظهر هنا طريقة فك التشفير المناسبة بعد اختيار الملف المشفر.")
        layout.addWidget(self.hint)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack)

        self.password = PasswordField("أدخل كلمة مرور فك التشفير", show_meter=False)
        self.password.textChanged.connect(lambda _: self.changed.emit())
        self.stack.addWidget(self.password)

        key_page = QWidget()
        key_layout = QVBoxLayout(key_page)
        key_layout.setContentsMargins(0, 0, 0, 0)
        key_layout.setSpacing(6)
        self.key_combo = QComboBox()
        self.key_combo.currentIndexChanged.connect(lambda _: self.changed.emit())
        key_layout.addWidget(self.key_combo)
        self.key_info = hint_label("")
        key_layout.addWidget(self.key_info)
        self.stack.addWidget(key_page)

        self.stack.setVisible(False)

    # ------------------------------------------------------------------ التهيئة
    def configure(self, wrap_alg: int, key_id: str = "") -> None:
        self._wrap_alg = wrap_alg
        self._key_id = key_id or ""
        self.password.clear()
        if wrap_alg == WRAP_PASSWORD:
            self._required_type = ""
            self.hint.setText("هذا الملف محمي بكلمة مرور — أدخل كلمة المرور التي استُخدمت عند التشفير.")
            self.stack.setCurrentIndex(0)
        elif wrap_alg == WRAP_X25519:
            self._required_type = KEY_X25519
            self.hint.setText("هذا الملف مشفّر بمفتاح عام X25519 — اختر المفتاح الخاص المقابل من خزنتك.")
            self.stack.setCurrentIndex(1)
        elif wrap_alg == WRAP_RSA_OAEP:
            self._required_type = KEY_RSA
            self.hint.setText("هذا الملف مشفّر بمفتاح عام RSA — اختر المفتاح الخاص المقابل من خزنتك.")
            self.stack.setCurrentIndex(1)
        else:
            self._required_type = ""
            self.hint.setText("طريقة تغليف المفتاح في هذا الملف غير مدعومة.")
        self.stack.setVisible(True)
        self.refresh_keys()
        self.changed.emit()

    def clear(self) -> None:
        self._wrap_alg = None
        self._key_id = ""
        self.password.clear()
        self.stack.setVisible(False)
        self.hint.setText("ستظهر هنا طريقة فك التشفير المناسبة بعد اختيار الملف المشفر.")

    def refresh_keys(self) -> None:
        self.key_combo.blockSignals(True)
        self.key_combo.clear()
        if not self._required_type:
            self.key_combo.blockSignals(False)
            return
        if not self._keys.is_unlocked:
            self.key_combo.blockSignals(False)
            self.key_info.setText(
                "خزنة المفاتيح مقفلة. افتحها من صفحة «إدارة المفاتيح» لتتمكن من اختيار مفتاحك الخاص."
            )
            return
        own = [r for r in self._keys.list_own_keys() if r.key_type == self._required_type]
        for record in own:
            self.key_combo.addItem(_format_key_label(record), record.key_id)
        if self._key_id:
            for idx in range(self.key_combo.count()):
                if self.key_combo.itemData(idx) == self._key_id:
                    self.key_combo.setCurrentIndex(idx)
                    break
        if not own:
            self.key_info.setText(
                f"لا يوجد مفتاح خاص من نوع {self._required_type} في خزنتك. أنشئه أو استعده أولاً."
            )
        else:
            self.key_info.setText("اختر المفتاح الخاص المطابق للمفتاح العام المستخدم في التشفير.")
        self.key_combo.blockSignals(False)

    # ------------------------------------------------------------------ القيم
    def mode(self) -> str:
        if self._wrap_alg == WRAP_PASSWORD:
            return "password"
        if self._wrap_alg in (WRAP_X25519, WRAP_RSA_OAEP):
            return "key"
        return "none"

    def password_value(self) -> str | None:
        return self.password.text() if self.mode() == "password" else None

    def private_key(self) -> PrivateKeyRef | None:
        if self.mode() != "key":
            return None
        key_id = self.key_combo.currentData()
        if not key_id:
            return None
        return self._keys.get_private_key(str(key_id))

    def validate(self) -> tuple[bool, str]:
        if self.mode() == "none":
            return False, "اختر ملفاً مشفراً صالحاً أولاً."
        if self.mode() == "password":
            if not self.password.text():
                return False, "أدخل كلمة المرور لفك التشفير."
            return True, ""
        if not self._keys.is_unlocked:
            return False, "خزنة المفاتيح مقفلة. افتحها من صفحة «إدارة المفاتيح» أولاً."
        if not self.key_combo.currentData():
            return False, f"اختر مفتاحاً خاصاً من نوع {self._required_type} من خزنتك."
        return True, ""


def populate_verify_combo(combo: QComboBox, key_service: KeyService) -> None:
    """يعبّئ قائمة مفاتيح التحقق Ed25519 العامة (مفاتيح الخزنة إن كانت مفتوحة + المستوردة)."""
    combo.blockSignals(True)
    current = combo.currentData()
    combo.clear()
    combo.addItem("— بدون تحقق من التوقيع —", "")
    seen: set[str] = set()
    if key_service.is_unlocked:
        for record in key_service.list_own_keys():
            if record.key_type == KEY_ED25519 and record.key_id not in seen:
                combo.addItem(_format_key_label(record), record.key_id)
                seen.add(record.key_id)
    for record in key_service.list_public_keys():
        if record.key_type == KEY_ED25519 and record.key_id not in seen:
            combo.addItem(_format_key_label(record), record.key_id)
            seen.add(record.key_id)
    if current:
        for idx in range(combo.count()):
            if combo.itemData(idx) == current:
                combo.setCurrentIndex(idx)
                break
    combo.blockSignals(False)


def describe_public_key(ref: PublicKeyRef | None) -> str:
    if ref is None:
        return ""
    return f"{ref.label or ref.key_id} — {ref.key_type} — {shorten_middle(ref.fingerprint, 12, 8)}"


def populate_signing_combo(combo: QComboBox, key_service: KeyService) -> int:
    """يعبّئ قائمة مفاتيح التوقيع الخاصة Ed25519 من الخزنة (إن كانت مفتوحة) ويعيد عددها."""
    current = combo.currentData()
    combo.blockSignals(True)
    combo.clear()
    own = []
    if key_service.is_unlocked:
        own = [r for r in key_service.list_own_keys() if r.key_type == KEY_ED25519]
    for record in own:
        combo.addItem(_format_key_label(record), record.key_id)
    if current:
        for idx in range(combo.count()):
            if combo.itemData(idx) == current:
                combo.setCurrentIndex(idx)
                break
    combo.blockSignals(False)
    return len(own)
