"""خدمة التوقيع الرقمي (Ed25519) والتحقق من التوقيعات والبصمات."""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from ..core.errors import KeyTypeMismatchError, SignatureError, ValidationError
from ..core.hashing import constant_time_equals, sha256_file
from ..core.key_material import KEY_ED25519, load_private_key, load_public_key
from ..core.signature import SIG_FORMAT, sign_file_metadata, verify_file_metadata
from ..storage.atomic import atomic_write_json
from ..storage.logger import get_logger
from ..util import utc_now_iso
from .common import (
    PrivateKeyRef,
    ProgressCallback,
    PublicKeyRef,
    SignResult,
    SubProgress,
    VerificationReport,
)

_log = get_logger("sign")
_MAX_SIG_FILE_SIZE = 64 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _report(
    status: str,
    valid: bool,
    title: str,
    message: str,
    **extra: Any,
) -> VerificationReport:
    return VerificationReport(status=status, valid=valid, title=title, message=message, **extra)


class SignService:
    """توقيع الملفات والتحقق من التوقيع الرقمي وحساب بصمة SHA-256 ومقارنتها."""

    def sign_file(
        self,
        file_path: str | Path,
        signer: PrivateKeyRef,
        output_path: str | Path | None = None,
        *,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
    ) -> SignResult:
        began = time.perf_counter()
        file_path = Path(file_path)
        if not file_path.is_file():
            raise ValidationError("الملف المطلوب توقيعه غير موجود.")
        if signer.key_type != KEY_ED25519:
            raise KeyTypeMismatchError("التوقيع الرقمي يتطلب مفتاح Ed25519.")
        private_obj = load_private_key(KEY_ED25519, signer.pem)
        size = file_path.stat().st_size

        sub = SubProgress(progress, 0.0, 80.0)
        digest = sha256_file(
            file_path,
            cancel_event=cancel_event,
            progress=lambda pct, msg: sub(pct / 100.0, msg),
        )
        sub(0.85, "إنشاء التوقيع الرقمي...")
        fields: dict[str, Any] = {
            "format": SIG_FORMAT,
            "key_id": signer.key_id,
            "algorithm": "Ed25519",
            "file_name": file_path.name,
            "file_size": size,
            "signed_at": utc_now_iso(),
            "sha256": digest,
            "fingerprint_sha256": signer.fingerprint,
        }
        signature_b64 = sign_file_metadata(private_obj, fields)
        document = dict(fields)
        document["signature"] = signature_b64

        sig_path = Path(output_path) if output_path is not None else file_path.with_name(file_path.name + ".sig")
        atomic_write_json(sig_path, document)
        sub(1.0, "تم إنشاء ملف التوقيع.")
        _log.info("file signed: key_id=%s size=%d", signer.key_id, size)
        return SignResult(
            sig_path=sig_path,
            key_id=signer.key_id,
            file_sha256=digest,
            elapsed=time.perf_counter() - began,
        )

    def verify_file(
        self,
        file_path: str | Path,
        sig_path: str | Path,
        public_key: PublicKeyRef,
        *,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
    ) -> VerificationReport:
        file_path = Path(file_path)
        sig_path = Path(sig_path)
        if not file_path.is_file():
            raise ValidationError("الملف المطلوب التحقق منه غير موجود.")
        if not sig_path.is_file():
            raise ValidationError("ملف التوقيع (.sig) غير موجود.")

        base_extra: dict[str, Any] = {"file_path": str(file_path)}

        # 1) قراءة ملف التوقيع والتحقق من بنيته
        try:
            if sig_path.stat().st_size > _MAX_SIG_FILE_SIZE:
                raise ValueError("sig file too large")
            doc = json.loads(sig_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            return _report(
                "invalid_sig_file", False, "ملف التوقيع غير صالح",
                "تعذّر قراءة ملف التوقيع (.sig) أو أن صيغته تالفة.", **base_extra,
            )
        required = ("format", "key_id", "algorithm", "file_name", "file_size", "signed_at",
                    "sha256", "fingerprint_sha256", "signature")
        if (
            not isinstance(doc, dict)
            or doc.get("format") != SIG_FORMAT
            or doc.get("algorithm") != "Ed25519"
            or any(key not in doc for key in required)
            or not isinstance(doc.get("sha256"), str)
            or not _HEX64.match(doc["sha256"].lower())
            or not isinstance(doc.get("fingerprint_sha256"), str)
            or not _HEX64.match(doc["fingerprint_sha256"].lower())
            or not isinstance(doc.get("signature"), str)
            or not isinstance(doc.get("file_size"), int)
        ):
            return _report(
                "invalid_sig_file", False, "ملف التوقيع غير صالح",
                "محتوى ملف التوقيع (.sig) لا يطابق الصيغة المعروفة UCS-SIG-1.", **base_extra,
            )

        extra: dict[str, Any] = {
            **base_extra,
            "expected_sha256": doc["sha256"].lower(),
            "key_id": str(doc["key_id"]),
            "fingerprint": doc["fingerprint_sha256"].lower(),
            "signed_at": str(doc["signed_at"]),
            "details": [
                f"اسم الملف وقت التوقيع: {doc['file_name']}",
                f"حجم الملف وقت التوقيع: {doc['file_size']} بايت",
                f"زمن التوقيع (UTC): {doc['signed_at']}",
                f"معرّف مفتاح التوقيع: {doc['key_id']}",
            ],
        }

        # 2) التحقق من أن المفتاح العام المقدم هو نفسه الذي وُقّع به الملف
        if public_key.key_type != KEY_ED25519:
            return _report(
                "key_mismatch", False, "مفتاح عام غير موثوق",
                "المفتاح العام المختار ليس من نوع Ed25519 ولا يصلح للتحقق من التوقيع.", **extra,
            )
        sig_fp = doc["fingerprint_sha256"].lower()
        sig_key_id = str(doc["key_id"])
        if not constant_time_equals(public_key.fingerprint.lower(), sig_fp) or (
            public_key.key_id and public_key.key_id != sig_key_id
        ):
            return _report(
                "key_mismatch", False, "مفتاح عام غير موثوق",
                "المفتاح العام المختار لا يطابق المفتاح الذي وُقّع به الملف (بصمة/معرّف مختلف). "
                "تأكد من استيراد المفتاح العام الصحيح من الموقّع.",
                **extra,
            )
        public_obj = load_public_key(KEY_ED25519, public_key.pem)

        # 3) التحقق من صحة التوقيع على الحمولة الوصفية
        if not verify_file_metadata(public_obj, {k: v for k, v in doc.items() if k != "signature"}, doc["signature"]):
            return _report(
                "invalid_signature", False, "التوقيع الرقمي غير صالح",
                "فشل التحقق من التوقيع: قد يكون ملف التوقيع (.sig) معدّلاً أو أن التوقيع لا يخص هذا المفتاح.",
                **extra,
            )

        # 4) إعادة حساب بصمة الملف ومقارنتها
        sub = SubProgress(progress, 0.0, 100.0)
        try:
            actual = sha256_file(
                file_path,
                cancel_event=cancel_event,
                progress=lambda pct, msg: sub(pct / 100.0, msg),
            )
        except FileNotFoundError as exc:
            raise ValidationError("الملف المطلوب التحقق منه غير موجود.") from exc
        extra["actual_sha256"] = actual
        if not constant_time_equals(actual, doc["sha256"].lower()) or file_path.stat().st_size != doc["file_size"]:
            return _report(
                "file_modified", False, "الملف معدّل بعد التوقيع",
                "التوقيع الرقمي صحيح لكن بصمة الملف الحالية لا تطابق البصمة المسجلة وقت التوقيع؛ "
                "الملف تعرّض للتعديل بعد توقيعه.",
                **extra,
            )

        return _report(
            "valid", True, "التوقيع صحيح والملف سليم",
            "تم التحقق من التوقيع الرقمي بنجاح وتطابقت بصمة SHA-256 للملف مع البصمة الموقعة.",
            **extra,
        )

    def verify_hash_only(
        self,
        file_path: str | Path,
        expected_hex: str,
        *,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
    ) -> VerificationReport:
        file_path = Path(file_path)
        if not file_path.is_file():
            raise ValidationError("الملف المطلوب التحقق منه غير موجود.")
        normalized = re.sub(r"[\s:\-]", "", (expected_hex or "")).lower()
        if not _HEX64.match(normalized):
            raise ValidationError("صيغة البصمة غير صحيحة: يجب أن تكون بصمة SHA-256 من 64 خانة سداسية عشرية.")
        sub = SubProgress(progress, 0.0, 100.0)
        actual = sha256_file(
            file_path,
            cancel_event=cancel_event,
            progress=lambda pct, msg: sub(pct / 100.0, msg),
        )
        matches = constant_time_equals(actual, normalized)
        if matches:
            return _report(
                "hash_match", True, "البصمة تطابق الملف",
                "بصمة SHA-256 المحسوبة للملف تطابق البصمة المُعلنة.",
                file_path=str(file_path), actual_sha256=actual, expected_sha256=normalized,
            )
        return _report(
            "hash_mismatch", False, "البصمة لا تطابق الملف",
            "بصمة SHA-256 المحسوبة للملف تختلف عن البصمة المُعلنة؛ الملف مختلف أو تعرّض للتعديل.",
            file_path=str(file_path), actual_sha256=actual, expected_sha256=normalized,
        )
