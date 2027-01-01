"""التوقيع الرقمي Ed25519 والتحقق منه (ملفات .sig وتوقيع الحزم المشفرة)."""
from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .hashing import StreamingHasher

INLINE_SIG_DOMAIN = b"UCS1-INLINE-SIG-v1\x00"
FILE_SIG_DOMAIN = b"UCS-FILE-SIG-v1\x00"
SIG_FORMAT = "UCS-SIG-1"


def new_inline_hasher(header_aad: bytes) -> StreamingHasher:
    """بادئة حساب البصمة الموقعة للحزمة: المجال + الترويسة (بحقل توقيع مصفّر)."""
    hasher = StreamingHasher()
    hasher.update(INLINE_SIG_DOMAIN)
    hasher.update(header_aad)
    return hasher


def sign_digest(private_key: Ed25519PrivateKey, digest: bytes) -> bytes:
    return private_key.sign(digest)


def verify_digest(public_key: Ed25519PublicKey, signature: bytes, digest: bytes) -> bool:
    if len(signature) != 64:
        return False
    try:
        public_key.verify(signature, digest)
        return True
    except InvalidSignature:
        return False


def canonical_signature_payload(fields: dict[str, Any]) -> bytes:
    """الحمولة الموقعة لملف .sig: حقول JSON الوصفية (بدون حقل signature) بترتيب قانوني."""
    cleaned = {k: v for k, v in fields.items() if k != "signature"}
    canonical = json.dumps(cleaned, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return FILE_SIG_DOMAIN + canonical.encode("utf-8")


def sign_file_metadata(private_key: Ed25519PrivateKey, fields: dict[str, Any]) -> str:
    payload = canonical_signature_payload(fields)
    return base64.b64encode(private_key.sign(payload)).decode("ascii")


def verify_file_metadata(public_key: Ed25519PublicKey, fields: dict[str, Any], signature_b64: str) -> bool:
    if not isinstance(signature_b64, str) or not isinstance(public_key, Ed25519PublicKey):
        return False
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(signature) != 64:
        return False
    try:
        public_key.verify(signature, canonical_signature_payload(fields))
        return True
    except InvalidSignature:
        return False
