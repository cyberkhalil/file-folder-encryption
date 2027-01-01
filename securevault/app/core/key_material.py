"""توليد أزواج المفاتيح (X25519 / Ed25519 / RSA) وتحميلها من PEM وحساب البصمات."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from .errors import KeyTypeMismatchError, ValidationError

KEY_X25519 = "X25519"
KEY_ED25519 = "ED25519"
KEY_RSA = "RSA"
KEY_TYPES = (KEY_X25519, KEY_ED25519, KEY_RSA)
RSA_ALLOWED_BITS = (3072, 4096)
RSA_MIN_BITS = 3072

PublicKeyObject = x25519.X25519PublicKey | ed25519.Ed25519PublicKey | RSAPublicKey
PrivateKeyObject = x25519.X25519PrivateKey | ed25519.Ed25519PrivateKey | RSAPrivateKey


@dataclass(frozen=True)
class GeneratedKeyPair:
    key_type: str
    public_pem: str
    private_pem: str
    fingerprint: str
    key_id: str
    bits: int = 0


def _raw_public_bytes(key_type: str, public_key: PublicKeyObject) -> bytes:
    if key_type in (KEY_X25519, KEY_ED25519):
        return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def fingerprint_of_public(key_type: str, public_key: PublicKeyObject) -> str:
    """بصمة SHA-256 للمفتاح العام (hex صغير)."""
    return hashlib.sha256(_raw_public_bytes(key_type, public_key)).hexdigest()


def key_id_from_fingerprint(fingerprint: str) -> str:
    """معرّف قصير للمفتاح = أول 16 خانة من البصمة (16 حرفاً = 16 بايت في الترويسة)."""
    return fingerprint[:16]


def public_key_to_pem(public_key: PublicKeyObject) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def private_key_to_pem(private_key: PrivateKeyObject) -> str:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _check_type(key_type: str, obj: object) -> None:
    expected = {
        KEY_X25519: x25519.X25519PublicKey,
        KEY_ED25519: ed25519.Ed25519PublicKey,
        KEY_RSA: rsa.RSAPublicKey,
    }[key_type]
    private_expected = {
        KEY_X25519: x25519.X25519PrivateKey,
        KEY_ED25519: ed25519.Ed25519PrivateKey,
        KEY_RSA: rsa.RSAPrivateKey,
    }[key_type]
    if not isinstance(obj, (expected, private_expected)):
        raise KeyTypeMismatchError(f"المفتاح ليس من النوع المتوقع ({key_type}).")


def load_public_key(key_type: str, pem: str) -> PublicKeyObject:
    if key_type not in KEY_TYPES:
        raise KeyTypeMismatchError("نوع المفتاح غير مدعوم.")
    try:
        key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise ValidationError("تعذّر قراءة المفتاح العام: صيغة PEM غير صالحة.") from exc
    _check_type(key_type, key)
    if key_type == KEY_RSA and key.key_size < RSA_MIN_BITS:
        raise ValidationError(f"مفتاح RSA يجب ألا يقل عن {RSA_MIN_BITS} بت.")
    return key  # type: ignore[return-value]


def load_private_key(key_type: str, pem: str) -> PrivateKeyObject:
    if key_type not in KEY_TYPES:
        raise KeyTypeMismatchError("نوع المفتاح غير مدعوم.")
    try:
        key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise ValidationError("تعذّر قراءة المفتاح الخاص.") from exc
    _check_type(key_type, key)
    return key  # type: ignore[return-value]


def generate_key_pair(key_type: str, rsa_bits: int = 3072) -> GeneratedKeyPair:
    """يولّد زوج مفاتيح جديداً باستخدام مولّد عشوائي آمن من مكتبة cryptography."""
    if key_type not in KEY_TYPES:
        raise ValidationError(f"نوع المفتاح ({key_type}) غير مدعوم.")
    bits = 0
    if key_type == KEY_X25519:
        private = x25519.X25519PrivateKey.generate()
    elif key_type == KEY_ED25519:
        private = ed25519.Ed25519PrivateKey.generate()
    else:
        if rsa_bits not in RSA_ALLOWED_BITS:
            raise ValidationError("حجم مفتاح RSA يجب أن يكون 3072 أو 4096 بت.")
        private = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        bits = rsa_bits
    public = private.public_key()
    fingerprint = fingerprint_of_public(key_type, public)
    return GeneratedKeyPair(
        key_type=key_type,
        public_pem=public_key_to_pem(public),
        private_pem=private_key_to_pem(private),
        fingerprint=fingerprint,
        key_id=key_id_from_fingerprint(fingerprint),
        bits=bits,
    )
