"""خدمة إدارة المفاتيح: توليد، تخزين مشفر، تصدير/استيراد المفاتيح العامة، وتحويلها لمراجع للاستخدام."""
from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization

from ..core.errors import (
    KeyNotFoundError,
    KeyStoreLockedError,
    KeyTypeMismatchError,
    ValidationError,
)
from ..core.key_material import (
    KEY_ED25519,
    KEY_RSA,
    KEY_TYPES,
    KEY_X25519,
    GeneratedKeyPair,
    generate_key_pair,
    load_private_key,
    load_public_key,
)
from ..core.kdf import DEFAULT_ARGON2_PARAMS, Argon2Params
from ..storage.atomic import atomic_write_bytes
from ..storage.keystore import KeyRecord, KeyStore
from ..storage.logger import get_logger
from ..storage.public_keys import (
    PublicKeyStore,
    export_public_file,
    import_public_file,
)
from ..util import utc_now_iso
from .common import PrivateKeyRef, PublicKeyRef

_log = get_logger("keys")


class KeyService:
    """واجهة موحدة للتعامل مع خزنة المفاتيح الخاصة ومخزن المفاتيح العامة."""

    def __init__(self, keystore: KeyStore, public_store: PublicKeyStore) -> None:
        self.keystore = keystore
        self.public_store = public_store

    # ---------------------------------------------------------------- حالة الخزنة
    @property
    def keystore_exists(self) -> bool:
        return self.keystore.exists

    @property
    def is_unlocked(self) -> bool:
        return self.keystore.is_unlocked

    def create_keystore(self, master_password: str, params: Argon2Params = DEFAULT_ARGON2_PARAMS) -> None:
        self.keystore.create(master_password, params)
        _log.info("keystore created (argon2 memory=%d KiB, iterations=%d, parallelism=%d)",
                  params.memory_kib, params.iterations, params.parallelism)

    def unlock(self, master_password: str) -> None:
        self.keystore.unlock(master_password)
        _log.info("keystore unlocked (%d keys)", len(self.keystore.list_keys()))

    def lock(self) -> None:
        self.keystore.lock()
        _log.info("keystore locked")

    def change_master_password(self, old_password: str, new_password: str) -> None:
        self.keystore.change_password(old_password, new_password)
        _log.info("keystore master password changed")

    # ---------------------------------------------------------------- المفاتيح الخاصة
    def generate_key(self, key_type: str, label: str = "", rsa_bits: int = 3072) -> KeyRecord:
        """يولّد زوج مفاتيح جديداً ويحفظه في الخزنة المشفرة. يعيد نسخة عامة (بدون المفتاح الخاص)."""
        if not self.is_unlocked:
            raise KeyStoreLockedError()
        if key_type not in KEY_TYPES:
            raise ValidationError(f"نوع المفتاح ({key_type}) غير مدعوم.")
        label = (label or "").strip()[:80]
        pair: GeneratedKeyPair = generate_key_pair(key_type, rsa_bits)
        record = KeyRecord(
            key_id=pair.key_id,
            key_type=pair.key_type,
            label=label or self._default_label(pair.key_type),
            created_at=utc_now_iso(),
            public_pem=pair.public_pem,
            private_pem=pair.private_pem,
            fingerprint=pair.fingerprint,
            bits=pair.bits,
        )
        self.keystore.add_key(record)
        _log.info("key generated: type=%s key_id=%s bits=%s", record.key_type, record.key_id, record.bits)
        return record.public_copy()

    @staticmethod
    def _default_label(key_type: str) -> str:
        return {KEY_X25519: "مفتاح تبادل X25519", KEY_ED25519: "مفتاح توقيع Ed25519", KEY_RSA: "مفتاح RSA"}.get(
            key_type, key_type
        )

    def list_own_keys(self) -> list[KeyRecord]:
        if not self.is_unlocked:
            raise KeyStoreLockedError()
        return self.keystore.public_keys()

    def delete_own_key(self, key_id: str) -> None:
        if not self.is_unlocked:
            raise KeyStoreLockedError()
        self.keystore.remove_key(key_id)
        _log.info("own key deleted: key_id=%s", key_id)

    # ---------------------------------------------------------------- التصدير والاستيراد
    def _find_own_record(self, key_id: str) -> KeyRecord:
        if not self.is_unlocked:
            raise KeyStoreLockedError()
        return self.keystore.get_key(key_id)

    def export_public_key(self, key_id: str, dest_path: str | Path) -> Path:
        """يصدّر المفتاح العام إلى ملف .pub قابل للمشاركة (عام وليس سرياً)."""
        try:
            record = self._find_own_record(key_id)
        except KeyStoreLockedError:
            record = self.public_store.get(key_id)
        except KeyNotFoundError:
            record = self.public_store.get(key_id)
        path = export_public_file(record.public_copy(), dest_path)
        _log.info("public key exported: key_id=%s", key_id)
        return path

    def export_private_key(self, key_id: str, export_password: str, dest_path: str | Path) -> Path:
        """يصدّر المفتاح الخاص فقط بصيغة PEM مشفّرة بكلمة مرور (لا يُصدَّر المفتاح الخاص صريحاً أبداً)."""
        if not export_password:
            raise ValidationError("يجب إدخال كلمة مرور لتشفير المفتاح الخاص المصدَّر.")
        record = self._find_own_record(key_id)
        if not record.private_pem:
            raise KeyNotFoundError("المفتاح الخاص المطلوب غير موجود في الخزنة.")
        private_obj = load_private_key(record.key_type, record.private_pem)
        encrypted_pem = private_obj.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(export_password.encode("utf-8")),
        )
        atomic_write_bytes(dest_path, encrypted_pem, mode=0o600)
        _log.info("private key exported (encrypted PEM): key_id=%s", key_id)
        return Path(dest_path)

    def import_public_key_file(self, path: str | Path) -> KeyRecord:
        """يقرأ ويتحقق من ملف .pub ويعيد سجلاً للمعاينة (لا يضيفه للمخزن حتى تأكيد المستخدم)."""
        return import_public_file(path)

    def add_public_key(self, record: KeyRecord) -> None:
        # تحقق إضافي من سلامة المفتاح قبل الحفظ
        load_public_key(record.key_type, record.public_pem)
        self.public_store.add(record)
        _log.info("public key imported: key_id=%s type=%s", record.key_id, record.key_type)

    def list_public_keys(self) -> list[KeyRecord]:
        return self.public_store.list_keys()

    def remove_public_key(self, key_id: str) -> None:
        self.public_store.remove(key_id)
        _log.info("public key removed: key_id=%s", key_id)

    # ---------------------------------------------------------------- مراجع جاهزة للاستخدام
    @staticmethod
    def _ref(record: KeyRecord) -> PublicKeyRef:
        return PublicKeyRef(
            key_id=record.key_id,
            key_type=record.key_type,
            pem=record.public_pem,
            fingerprint=record.fingerprint,
            label=record.label,
        )

    def list_public_refs(self, key_types: tuple[str, ...] = (KEY_X25519, KEY_RSA)) -> list[PublicKeyRef]:
        """المفاتيح العامة المتاحة للاختيار: مفاتيح الخزنة (إن كانت مفتوحة) ثم المفاتيح المستوردة."""
        refs: list[PublicKeyRef] = []
        seen: set[str] = set()
        if self.is_unlocked:
            for record in self.keystore.public_keys():
                if record.key_type in key_types and record.key_id not in seen:
                    refs.append(self._ref(record))
                    seen.add(record.key_id)
        for record in self.public_store.list_keys():
            if record.key_type in key_types and record.key_id not in seen:
                refs.append(self._ref(record))
                seen.add(record.key_id)
        return refs

    def get_public_ref(self, key_id: str, expected_types: tuple[str, ...] | None = None) -> PublicKeyRef:
        record: KeyRecord | None = None
        if self.is_unlocked:
            try:
                record = self.keystore.get_key(key_id).public_copy()
            except KeyNotFoundError:
                record = None
        if record is None:
            record = self.public_store.get(key_id)
        if expected_types is not None and record.key_type not in expected_types:
            raise KeyTypeMismatchError(
                f"المفتاح ({record.label or record.key_id}) من نوع {record.key_type} ولا يصلح لهذه العملية."
            )
        return self._ref(record)

    def get_recipient(self, key_id: str) -> PublicKeyRef:
        """مفتاح عام صالح لتشفير الملفات (X25519 أو RSA)."""
        return self.get_public_ref(key_id, (KEY_X25519, KEY_RSA))

    def get_verification_key(self, key_id: str) -> PublicKeyRef:
        """مفتاح عام صالح للتحقق من التوقيعات (Ed25519)."""
        return self.get_public_ref(key_id, (KEY_ED25519,))

    def get_private_key(self, key_id: str) -> PrivateKeyRef:
        """يعيد المفتاح الخاص من الخزنة المفتوحة (للاستخدام اللحظي داخل عملية واحدة)."""
        record = self._find_own_record(key_id)
        if not record.private_pem:
            raise KeyNotFoundError("المفتاح الخاص غير موجود في الخزنة.")
        return PrivateKeyRef(
            key_id=record.key_id,
            key_type=record.key_type,
            pem=record.private_pem,
            public_pem=record.public_pem,
            fingerprint=record.fingerprint,
        )

    def get_signing_key(self, key_id: str) -> PrivateKeyRef:
        ref = self.get_private_key(key_id)
        if ref.key_type != KEY_ED25519:
            raise KeyTypeMismatchError("التوقيع الرقمي يتطلب مفتاح Ed25519.")
        return ref
