"""مخزن المفاتيح العامة المستوردة وتنسيق ملف تبادل المفاتيح العامة (.pub)."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from ..core.errors import (
    InvalidFormatError,
    KeyNotFoundError,
    KeyStoreError,
    KeyTypeMismatchError,
    PublicKeyImportError,
    ValidationError,
)
from ..core.hashing import constant_time_equals
from ..core.key_material import (
    KEY_TYPES,
    fingerprint_of_public,
    key_id_from_fingerprint,
    load_public_key,
)
from .atomic import atomic_write_json, atomic_write_bytes
from .keystore import KeyRecord
from pathlib import Path as _Path

PUB_FORMAT = "UCS-PUB-1"
PUBSTORE_FORMAT = "UCS-PUBSTORE-1"
_MAX_PUBLIC_FILE_SIZE = 256 * 1024


def export_public_document(record: KeyRecord) -> dict[str, Any]:
    """مستند JSON لملف المفتاح العام القابل للمشاركة."""
    return {
        "format": PUB_FORMAT,
        "key_id": record.key_id,
        "key_type": record.key_type,
        "label": record.label,
        "created_at": record.created_at,
        "bits": record.bits,
        "public_key_pem": record.public_pem,
        "fingerprint_sha256": record.fingerprint,
    }


def export_public_file(record: KeyRecord, path: str | Path) -> Path:
    return atomic_write_json(path, export_public_document(record))


def parse_public_document(data: Any) -> KeyRecord:
    """يتحقق من مستند مفتاح عام ويعيد سجلاً بعد إعادة حساب البصمة ومطابقتها."""
    if not isinstance(data, dict):
        raise PublicKeyImportError("محتوى ملف المفتاح العام غير صالح.")
    if data.get("format") != PUB_FORMAT:
        raise PublicKeyImportError("صيغة ملف المفتاح العام غير معروفة (المتوقع UCS-PUB-1).")
    key_type = data.get("key_type")
    pem = data.get("public_key_pem")
    stored_fp = data.get("fingerprint_sha256")
    stored_id = data.get("key_id")
    if key_type not in KEY_TYPES:
        raise PublicKeyImportError(f"نوع المفتاح في الملف غير مدعوم: {key_type!r}")
    if not isinstance(pem, str) or not isinstance(stored_fp, str) or not isinstance(stored_id, str):
        raise PublicKeyImportError("ملف المفتاح العام ناقص الحقول المطلوبة.")
    try:
        public_key = load_public_key(key_type, pem)
    except (ValidationError, KeyTypeMismatchError) as exc:
        raise PublicKeyImportError(str(exc)) from exc
    actual_fp = fingerprint_of_public(key_type, public_key)
    if not constant_time_equals(actual_fp, stored_fp.strip().lower()):
        raise PublicKeyImportError(
            "بصمة المفتاح العام لا تطابق محتوى المفتاح: الملف قد يكون معدّلاً أو تالفاً."
        )
    actual_id = key_id_from_fingerprint(actual_fp)
    if stored_id and not constant_time_equals(actual_id, stored_id.strip().lower()):
        raise PublicKeyImportError("معرّف المفتاح لا يطابق بصمة المفتاح العام.")
    label = data.get("label", "")
    if not isinstance(label, str):
        label = ""
    created_at = data.get("created_at", "")
    if not isinstance(created_at, str):
        created_at = ""
    bits = data.get("bits", 0)
    if not isinstance(bits, int):
        bits = 0
    return KeyRecord(
        key_id=actual_id,
        key_type=key_type,
        label=label.strip()[:100],
        created_at=created_at,
        public_pem=pem,
        private_pem=None,
        fingerprint=actual_fp,
        bits=bits,
    )


def import_public_file(path: str | Path) -> KeyRecord:
    path = Path(path)
    try:
        size = path.stat().st_size
        if size > _MAX_PUBLIC_FILE_SIZE:
            raise PublicKeyImportError("ملف المفتاح العام أكبر من الحجم المسموح.")
        data = json.loads(path.read_text(encoding="utf-8"))
    except PublicKeyImportError:
        raise
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise PublicKeyImportError("تعذّر قراءة ملف المفتاح العام أو أن صيغته غير صالحة.") from exc
    return parse_public_document(data)


class PublicKeyStore:
    """مخزن دائم للمفاتيح العامة المستوردة (غير سرية) في ملف JSON غير مشفّر."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._keys: list[KeyRecord] = self._load()

    def _load(self) -> list[KeyRecord]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(raw, dict) or raw.get("format") != PUBSTORE_FORMAT:
            return []
        records: list[KeyRecord] = []
        for item in raw.get("keys", []):
            try:
                record = KeyRecord.from_dict(item)
            except InvalidFormatError:
                continue
            record.private_pem = None
            records.append(record)
        return records

    def _save(self) -> None:
        payload = {"format": PUBSTORE_FORMAT, "keys": [k.to_dict(include_private=False) for k in self._keys]}
        atomic_write_json(self.path, payload)

    def list_keys(self) -> list[KeyRecord]:
        return [replace(k) for k in self._keys]

    def get(self, key_id: str) -> KeyRecord:
        for key in self._keys:
            if key.key_id == key_id:
                return replace(key)
        raise KeyNotFoundError(f"المفتاح العام ({key_id}) غير موجود في المخزن.")

    def add(self, record: KeyRecord) -> None:
        for index, existing in enumerate(self._keys):
            if existing.key_id == record.key_id:
                if not constant_time_equals(existing.fingerprint, record.fingerprint):
                    raise KeyStoreError("يوجد مفتاح عام بالمعرّف نفسه لكن ببصمة مختلفة: تم رفض الاستيراد.")
                updated = record.public_copy()
                self._keys[index] = updated
                self._save()
                return
        self._keys.append(record.public_copy())
        try:
            self._save()
        except Exception:
            self._keys.pop()
            raise

    def remove(self, key_id: str) -> None:
        for index, existing in enumerate(self._keys):
            if existing.key_id == key_id:
                removed = self._keys.pop(index)
                try:
                    self._save()
                except Exception:
                    self._keys.insert(index, removed)
                    raise
                return
        raise KeyNotFoundError(f"المفتاح العام ({key_id}) غير موجود في المخزن.")
