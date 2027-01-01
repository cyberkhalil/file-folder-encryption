"""تغليف مفتاح الجلسة وفك تغليفه: كلمة المرور (Argon2id) أو X25519+HKDF أو RSA-OAEP."""
from __future__ import annotations

import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import AuthenticationError, KeyTypeMismatchError
from .file_format import (
    EPHEMERAL_KEY_SIZE,
    NONCE_SIZE,
    SALT_SIZE,
    WRAP_NONCE_SIZE,
    WRAP_PASSWORD,
    WRAP_RSA_OAEP,
    WRAP_X25519,
)
from .kdf import DEFAULT_ARGON2_PARAMS, Argon2Params, derive_key, generate_salt

SESSION_KEY_SIZE = 32
_KEY_WRAP_AAD = b"UCS1-KEYWRAP-v1"
_HKDF_INFO = b"UCAS-SecureVault-KEK-v1"


@dataclass(frozen=True)
class WrappedKey:
    """نتيجة تغليف مفتاح الجلسة كما تُخزَّن في ترويسة الملف."""

    wrap_alg: int
    wrapped_key: bytes
    salt: bytes = bytes(SALT_SIZE)
    wrap_nonce: bytes = bytes(WRAP_NONCE_SIZE)
    ephemeral_public: bytes = bytes(EPHEMERAL_KEY_SIZE)
    kdf_memory_kib: int = 0
    kdf_iterations: int = 0
    kdf_parallelism: int = 0


def _validate_session_key(session_key: bytes) -> None:
    if len(session_key) != SESSION_KEY_SIZE:
        raise ValueError("مفتاح الجلسة يجب أن يكون بطول 256 بت.")


# --------------------------------------------------------------------------- كلمة المرور
def wrap_with_password(
    session_key: bytes,
    password: str,
    params: Argon2Params = DEFAULT_ARGON2_PARAMS,
) -> WrappedKey:
    """يشتق KEK من كلمة المرور عبر Argon2id ثم يغلّف مفتاح الجلسة بـ AES-256-GCM."""
    _validate_session_key(session_key)
    salt = generate_salt()
    kek = derive_key(password, salt, params)
    nonce = secrets.token_bytes(WRAP_NONCE_SIZE)
    wrapped = AESGCM(kek).encrypt(nonce, session_key, _KEY_WRAP_AAD)
    return WrappedKey(
        wrap_alg=WRAP_PASSWORD,
        wrapped_key=wrapped,
        salt=salt,
        wrap_nonce=nonce,
        kdf_memory_kib=params.memory_kib,
        kdf_iterations=params.iterations,
        kdf_parallelism=params.parallelism,
    )


def unwrap_with_password(
    wrapped_key: bytes,
    password: str,
    *,
    salt: bytes,
    wrap_nonce: bytes,
    memory_kib: int,
    iterations: int,
    parallelism: int,
) -> bytes:
    params = Argon2Params(memory_kib=memory_kib, iterations=iterations, parallelism=parallelism)
    kek = derive_key(password, salt, params)
    try:
        return AESGCM(kek).decrypt(wrap_nonce, wrapped_key, _KEY_WRAP_AAD)
    except InvalidTag as exc:
        raise AuthenticationError(
            "كلمة المرور غير صحيحة أو أن الملف تعرّض للتعديل (فشل فك تغليف مفتاح الجلسة)."
        ) from exc


# --------------------------------------------------------------------------- X25519 + HKDF
def wrap_with_x25519(session_key: bytes, recipient_public: x25519.X25519PublicKey) -> WrappedKey:
    """ECDH مع مفتاح مؤقت + HKDF-SHA256 → KEK يغلّف مفتاح الجلسة بـ AES-256-GCM."""
    _validate_session_key(session_key)
    ephemeral_private = x25519.X25519PrivateKey.generate()
    shared = ephemeral_private.exchange(recipient_public)
    salt = generate_salt()
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=_HKDF_INFO).derive(shared)
    nonce = secrets.token_bytes(WRAP_NONCE_SIZE)
    wrapped = AESGCM(kek).encrypt(nonce, session_key, _KEY_WRAP_AAD)
    ephemeral_public = ephemeral_private.public_key().public_bytes_raw()
    return WrappedKey(
        wrap_alg=WRAP_X25519,
        wrapped_key=wrapped,
        salt=salt,
        wrap_nonce=nonce,
        ephemeral_public=ephemeral_public,
    )


def unwrap_with_x25519(
    wrapped_key: bytes,
    recipient_private: x25519.X25519PrivateKey,
    *,
    salt: bytes,
    wrap_nonce: bytes,
    ephemeral_public: bytes,
) -> bytes:
    try:
        ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(ephemeral_public)
        shared = recipient_private.exchange(ephemeral_pub)
    except ValueError as exc:
        raise AuthenticationError("المفتاح المؤقت في الترويسة غير صالح أو أن الملف تالف.") from exc
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=_HKDF_INFO).derive(shared)
    try:
        return AESGCM(kek).decrypt(wrap_nonce, wrapped_key, _KEY_WRAP_AAD)
    except InvalidTag as exc:
        raise AuthenticationError(
            "المفتاح الخاص غير مطابق للمفتاح العام المستخدم في التشفير، أو أن الملف تعرّض للتعديل."
        ) from exc


# --------------------------------------------------------------------------- RSA-OAEP
def wrap_with_rsa(session_key: bytes, recipient_public: rsa.RSAPublicKey) -> WrappedKey:
    """تغليف مفتاح الجلسة مباشرة بالمفتاح العام للمستلم باستخدام RSA-OAEP (SHA-256)."""
    _validate_session_key(session_key)
    wrapped = recipient_public.encrypt(
        session_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return WrappedKey(wrap_alg=WRAP_RSA_OAEP, wrapped_key=wrapped)


def unwrap_with_rsa(wrapped_key: bytes, recipient_private: rsa.RSAPrivateKey) -> bytes:
    try:
        return recipient_private.decrypt(
            wrapped_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
    except ValueError as exc:
        raise AuthenticationError(
            "المفتاح الخاص غير مطابق للمفتاح العام المستخدم في التشفير، أو أن الملف تعرّض للتعديل."
        ) from exc


def recipient_key_algorithm(recipient_public: object) -> int:
    """يعيد معرّف خوارزمية التغليف المناسبة لنوع المفتاح العام."""
    if isinstance(recipient_public, x25519.X25519PublicKey):
        return WRAP_X25519
    if isinstance(recipient_public, rsa.RSAPublicKey):
        return WRAP_RSA_OAEP
    raise KeyTypeMismatchError("نوع المفتاح العام لا يصلح لتشفير الملفات (المطلوب X25519 أو RSA).")
