"""خزنة المفاتيح الخاصة: ملف JSON مشفّر بالكامل بـ AES-256-GCM بمفتاح مشتق عبر Argon2id."""
from __future__ import annotations

import base64
import binascii
import json
import secrets
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..core.errors import (
    InvalidFormatError,
    KeyNotFoundError,
    KeyStoreError,
    KeyStoreExistsError,
    KeyStoreLockedError,
    KeyStoreNotFoundError,
    ValidationError,
    WrongPasswordError,
)
from ..core.kdf import Argon2Params, DEFAULT_ARGON2_PARAMS, derive_key, generate_salt
from ..core.key_material import KEY_TYPES
from ..util import utc_now_iso
from .atomic import atomic_write_json

KEYSTORE_FORMAT = "UCS-KEYSTORE-1"
KEYSTORE_VERSION = 1
_AAD = KEYSTORE_FORMAT.encode("ascii")
_NONCE_SIZE = 12
_PRIVATE_FILE_MODE = 0o600


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: Any, what: str) -> bytes:
    if not isinstance(text, str):
        raise InvalidFormatError(f"قيمة {what} المشفرة غير صالحة.")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise InvalidFormatError(f"قيمة {what} المشفرة غير صالحة.") from exc


@dataclass
class KeyRecord:
    """سجل مفتاح واحد (داخل الخزنة المشفرة أو في مخزن المفاتيح العامة)."""

    key_id: str
    key_type: str
    label: str
    created_at: str
    public_pem: str
    private_pem: str | None = None
    fingerprint: str = ""
    bits: int = 0

    def public_copy(self) -> "KeyRecord":
        return replace(self, private_pem=None)

    def to_dict(self, *, include_private: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "key_id": self.key_id,
            "key_type": self.key_type,
            "label": self.label,
            "created_at": self.created_at,
            "public_key_pem": self.public_pem,
            "fingerprint_sha256": self.fingerprint,
            "bits": self.bits,
        }
        if include_private and self.private_pem is not None:
            data["private_key_pem"] = self.private_pem
        return data

    @classmethod
    def from_dict(cls, data: Any) -> "KeyRecord":
        if not isinstance(data, dict):
            raise InvalidFormatError("سجل المفتاح غير صالح.")
        try:
            key_type = str(data["key_type"])
            record = cls(
                key_id=str(data["key_id"]),
                key_type=key_type,
                label=str(data.get("label", "")),
                created_at=str(data.get("created_at", "")),
                public_pem=str(data["public_key_pem"]),
                private_pem=data.get("private_key_pem"),
                fingerprint=str(data["fingerprint_sha256"]),
                bits=int(data.get("bits", 0) or 0),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidFormatError("سجل المفتاح في الخزنة غير مكتمل أو تالف.") from exc
        if record.key_type not in KEY_TYPES:
            raise InvalidFormatError(f"نوع مفتاح غير مدعوم في الخزنة: {record.key_type}")
        if not record.key_id or len(record.key_id) > 16:
            raise InvalidFormatError("معرّف المفتاح في الخزنة غير صالح.")
        return record


class KeyStore:
    """الخزنة المشفرة للمفاتيح الخاصة والعامة للمستخدم."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._keys: list[KeyRecord] = []
        self._kek: bytes | None = None
        self._salt: bytes | None = None
        self._params: Argon2Params | None = None

    # ---------------------------------------------------------------- الحالة
    @property
    def exists(self) -> bool:
        return self.path.is_file()

    @property
    def is_unlocked(self) -> bool:
        return self._kek is not None

    # ---------------------------------------------------------------- قراءة/كتابة المغلف
    def _read_envelope(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise KeyStoreNotFoundError() from exc
        except (OSError, ValueError) as exc:
            raise KeyStoreError("تعذّر قراءة ملف خزنة المفاتيح: الملف تالف أو غير قابل للوصول.") from exc
        if not isinstance(raw, dict) or raw.get("format") != KEYSTORE_FORMAT:
            raise KeyStoreError("صيغة ملف خزنة المفاتيح غير معروفة.")
        return raw

    @staticmethod
    def _parse_envelope(envelope: dict[str, Any]) -> tuple[Argon2Params, bytes, bytes, bytes]:
        try:
            kdf = envelope["kdf"]
            cipher = envelope["cipher"]
            if kdf.get("name") != "argon2id":
                raise ValidationError("دالة اشتقاق المفاتيح في الخزنة غير مدعومة.")
            if cipher.get("name") != "aes-256-gcm":
                raise ValidationError("خوارزمية تشفير الخزنة غير مدعومة.")
            params = Argon2Params(
                memory_kib=int(kdf["memory_kib"]),
                iterations=int(kdf["iterations"]),
                parallelism=int(kdf["parallelism"]),
            )
            params.validate()
            salt = _b64d(kdf.get("salt"), "salt")
            if len(salt) != 16:
                raise InvalidFormatError("طول ملح الخزنة غير صالح.")
            nonce = _b64d(cipher.get("nonce"), "nonce")
            if len(nonce) != _NONCE_SIZE:
                raise InvalidFormatError("طول Nonce الخزنة غير صالح.")
            ciphertext = _b64d(cipher.get("ciphertext"), "ciphertext")
        except (KeyError, TypeError, ValueError, AttributeError, ValidationError, InvalidFormatError) as exc:
            raise KeyStoreError("ملف خزنة المفاتيح تالف أو غير مكتمل.") from exc
        return params, salt, nonce, ciphertext

    def _decrypt_envelope(self, envelope: dict[str, Any], password: str) -> tuple[list[KeyRecord], bytes, bytes, Argon2Params]:
        params, salt, nonce, ciphertext = self._parse_envelope(envelope)
        kek = derive_key(password, salt, params)
        try:
            plaintext = AESGCM(kek).decrypt(nonce, ciphertext, _AAD)
        except InvalidTag as exc:
            raise WrongPasswordError() from exc
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KeyStoreError("محتوى خزنة المفاتيح تالف.") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
            raise KeyStoreError("محتوى خزنة المفاتيح تالف.")
        try:
            keys = [KeyRecord.from_dict(item) for item in payload["keys"]]
        except InvalidFormatError as exc:
            raise KeyStoreError(str(exc)) from exc
        if len({k.key_id for k in keys}) != len(keys):
            raise KeyStoreError("خزنة المفاتيح تحتوي على معرّفات مفاتيح مكررة.")
        return keys, kek, salt, params

    def _write_envelope(self, keys: list[KeyRecord], kek: bytes, salt: bytes, params: Argon2Params) -> None:
        payload = json.dumps(
            {"version": KEYSTORE_VERSION, "keys": [k.to_dict(include_private=True) for k in keys]},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        nonce = secrets.token_bytes(_NONCE_SIZE)  # Nonce جديد لكل حفظ مع المفتاح نفسه
        ciphertext = AESGCM(kek).encrypt(nonce, payload, _AAD)
        envelope = {
            "format": KEYSTORE_FORMAT,
            "kdf": {
                "name": "argon2id",
                "memory_kib": params.memory_kib,
                "iterations": params.iterations,
                "parallelism": params.parallelism,
                "salt": _b64e(salt),
            },
            "cipher": {"name": "aes-256-gcm", "nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)},
            "updated_at": utc_now_iso(),
        }
        atomic_write_json(self.path, envelope, mode=_PRIVATE_FILE_MODE)

    # ---------------------------------------------------------------- العمليات
    def create(self, master_password: str, params: Argon2Params = DEFAULT_ARGON2_PARAMS) -> None:
        if self.exists:
            raise KeyStoreExistsError()
        if not master_password:
            raise ValidationError("كلمة المرور الرئيسية لا يمكن أن تكون فارغة.")
        params.validate()
        salt = generate_salt()
        kek = derive_key(master_password, salt, params)
        self._write_envelope([], kek, salt, params)
        self._keys = []
        self._kek = kek
        self._salt = salt
        self._params = params

    def unlock(self, master_password: str) -> None:
        if not self.exists:
            raise KeyStoreNotFoundError()
        if not master_password:
            raise WrongPasswordError()
        envelope = self._read_envelope()
        keys, kek, salt, params = self._decrypt_envelope(envelope, master_password)
        self._keys = keys
        self._kek = kek
        self._salt = salt
        self._params = params

    def lock(self) -> None:
        self._keys = []
        self._kek = None
        self._salt = None
        self._params = None

    def change_password(self, old_password: str, new_password: str) -> None:
        if not self.exists:
            raise KeyStoreNotFoundError()
        if not new_password:
            raise ValidationError("كلمة المرور الجديدة لا يمكن أن تكون فارغة.")
        envelope = self._read_envelope()
        keys, _, _, params = self._decrypt_envelope(envelope, old_password)
        new_salt = generate_salt()
        new_kek = derive_key(new_password, new_salt, params)
        self._write_envelope(keys, new_kek, new_salt, params)
        self._keys = keys
        self._kek = new_kek
        self._salt = new_salt
        self._params = params

    def _require_unlocked(self) -> None:
        if not self.is_unlocked or self._kek is None or self._salt is None or self._params is None:
            raise KeyStoreLockedError()

    def save(self) -> None:
        self._require_unlocked()
        assert self._kek is not None and self._salt is not None and self._params is not None
        self._write_envelope(self._keys, self._kek, self._salt, self._params)

    def list_keys(self) -> list[KeyRecord]:
        self._require_unlocked()
        return [replace(k) for k in self._keys]

    def public_keys(self) -> list[KeyRecord]:
        return [k.public_copy() for k in self.list_keys()]

    def get_key(self, key_id: str) -> KeyRecord:
        self._require_unlocked()
        for key in self._keys:
            if key.key_id == key_id:
                return replace(key)
        raise KeyNotFoundError(f"المفتاح ({key_id}) غير موجود في خزنة المفاتيح.")

    def add_key(self, record: KeyRecord) -> None:
        self._require_unlocked()
        if any(k.key_id == record.key_id for k in self._keys):
            raise KeyStoreError(f"يوجد مفتاح بالمعرّف نفسه ({record.key_id}) في الخزنة.")
        self._keys.append(replace(record))
        try:
            self.save()
        except Exception:
            self._keys.pop()
            raise

    def remove_key(self, key_id: str) -> None:
        self._require_unlocked()
        for index, key in enumerate(self._keys):
            if key.key_id == key_id:
                removed = self._keys.pop(index)
                try:
                    self.save()
                except Exception:
                    self._keys.insert(index, removed)
                    raise
                return
        raise KeyNotFoundError(f"المفتاح ({key_id}) غير موجود في خزنة المفاتيح.")
