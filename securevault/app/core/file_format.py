"""بنية الملف المشفر (.ucs للملفات و .ucsf للمجلدات) — الإصدار الأول UCS1.

تخطيط الملف:
    [الترويسة (Header)] [النص المشفر (Ciphertext)] [وسم المصادقة (Tag) / حزم ChaCha20]

الترويسة كاملة تُستخدم كبيانات إضافية مصادق عليها (AAD) في تشفير المحتوى،
بعد تصفير حقل التوقيع (64 بايت) حتى يمكن توقيع الحزمة ثم وضع التوقيع في مكانه.
"""
from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from .errors import InvalidFormatError, UnsupportedAlgorithmError

MAGIC = b"UCS1"
VERSION = 1

# معرّفات خوارزميات تشفير المحتوى (Suite ID)
SUITE_AES_256_GCM = 1
SUITE_CHACHA20_POLY1305 = 2
SUITE_NAMES = {
    SUITE_AES_256_GCM: "AES-256-GCM",
    SUITE_CHACHA20_POLY1305: "ChaCha20-Poly1305",
}

# معرّفات طريقة تغليف مفتاح الجلسة (Key Wrap Alg)
WRAP_PASSWORD = 1
WRAP_X25519 = 2
WRAP_RSA_OAEP = 3
WRAP_NAMES = {
    WRAP_PASSWORD: "كلمة مرور (Argon2id)",
    WRAP_X25519: "X25519 + HKDF-SHA256",
    WRAP_RSA_OAEP: "RSA-OAEP",
}

# أعلام الترويسة
FLAG_SIGNED = 0x01
KNOWN_FLAGS = FLAG_SIGNED

KEY_ID_SIZE = 16
NONCE_SIZE = 12
SALT_SIZE = 16
EPHEMERAL_KEY_SIZE = 32
WRAP_NONCE_SIZE = 12
TAG_SIZE = 16
SIGNATURE_SIZE = 64

MAX_WRAPPED_KEY_SIZE = 4096
MAX_METADATA_SIZE = 1024 * 1024

# magic, version, suite_id, wrap_alg, flags,
# key_id, nonce, salt, ephemeral_public, wrap_nonce,
# kdf_memory_kib, kdf_iterations, kdf_parallelism, wrapped_key_len
_PREFIX = struct.Struct(">4sBBBB16s12s16s32s12sIIIH")
_META_LEN = struct.Struct(">I")
_HEADER_LEN = struct.Struct(">I")


def _read_exact(stream: BinaryIO, n: int, what: str) -> bytes:
    data = stream.read(n)
    if len(data) != n:
        raise InvalidFormatError(f"الملف غير مكتمل أو تالف (تعذّر قراءة {what}).")
    return data


def _validate_bytes(name: str, value: bytes, expected: int) -> None:
    if not isinstance(value, (bytes, bytearray)) or len(value) != expected:
        raise InvalidFormatError(f"حقل {name} في الترويسة يجب أن يكون بطول {expected} بايت.")


@dataclass
class FileHeader:
    """حقول ترويسة الملف المشفر."""

    suite_id: int
    wrap_alg: int
    nonce: bytes
    key_id: str = ""
    salt: bytes = bytes(SALT_SIZE)
    ephemeral_public: bytes = bytes(EPHEMERAL_KEY_SIZE)
    wrap_nonce: bytes = bytes(WRAP_NONCE_SIZE)
    kdf_memory_kib: int = 0
    kdf_iterations: int = 0
    kdf_parallelism: int = 0
    wrapped_key: bytes = b""
    metadata: dict[str, Any] = field(default_factory=dict)
    flags: int = 0
    signature: bytes = bytes(SIGNATURE_SIZE)

    # ------------------------------------------------------------------ خصائص مساعدة
    @property
    def is_signed(self) -> bool:
        return bool(self.flags & FLAG_SIGNED)

    @property
    def suite_name(self) -> str:
        return SUITE_NAMES.get(self.suite_id, f"غير معروف ({self.suite_id})")

    @property
    def wrap_name(self) -> str:
        return WRAP_NAMES.get(self.wrap_alg, f"غير معروف ({self.wrap_alg})")

    @property
    def original_name(self) -> str:
        return str(self.metadata.get("name", ""))

    @property
    def original_size(self) -> int:
        try:
            return int(self.metadata.get("size", 0))
        except (TypeError, ValueError):
            return 0

    @property
    def kind(self) -> str:
        return str(self.metadata.get("kind", "file"))

    def validate(self) -> None:
        if self.suite_id not in SUITE_NAMES:
            raise UnsupportedAlgorithmError(f"مجموعة الخوارزميات ({self.suite_id}) غير مدعومة.")
        if self.wrap_alg not in WRAP_NAMES:
            raise UnsupportedAlgorithmError(f"طريقة تغليف المفتاح ({self.wrap_alg}) غير مدعومة.")
        if self.flags & ~KNOWN_FLAGS:
            raise InvalidFormatError("ترويسة الملف تحتوي على أعلام غير معروفة.")
        _validate_bytes("nonce", self.nonce, NONCE_SIZE)
        _validate_bytes("salt", self.salt, SALT_SIZE)
        _validate_bytes("ephemeral_public", self.ephemeral_public, EPHEMERAL_KEY_SIZE)
        _validate_bytes("wrap_nonce", self.wrap_nonce, WRAP_NONCE_SIZE)
        _validate_bytes("signature", self.signature, SIGNATURE_SIZE)
        if not isinstance(self.wrapped_key, (bytes, bytearray)) or not (0 < len(self.wrapped_key) <= MAX_WRAPPED_KEY_SIZE):
            raise InvalidFormatError("حقل المفتاح المغلف في الترويسة غير صالح.")
        try:
            self.key_id.encode("ascii")
        except (UnicodeEncodeError, AttributeError) as exc:
            raise InvalidFormatError("معرّف المفتاح في الترويسة غير صالح.") from exc
        if len(self.key_id.encode("ascii")) > KEY_ID_SIZE:
            raise InvalidFormatError("معرّف المفتاح في الترويسة أطول من المسموح.")
        if not isinstance(self.metadata, dict):
            raise InvalidFormatError("البيانات الوصفية في الترويسة غير صالحة.")
        for value in (self.kdf_memory_kib, self.kdf_iterations, self.kdf_parallelism):
            if not isinstance(value, int) or value < 0:
                raise InvalidFormatError("معاملات KDF في الترويسة غير صالحة.")

    # ------------------------------------------------------------------ الترميز
    def encode(self, include_signature: bool = True) -> bytes:
        self.validate()
        key_id_bytes = self.key_id.encode("ascii").ljust(KEY_ID_SIZE, b"\x00")
        metadata_bytes = json.dumps(
            self.metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if len(metadata_bytes) > MAX_METADATA_SIZE:
            raise InvalidFormatError("البيانات الوصفية أكبر من الحد المسموح.")

        prefix = _PREFIX.pack(
            MAGIC,
            VERSION,
            self.suite_id,
            self.wrap_alg,
            self.flags,
            key_id_bytes,
            self.nonce,
            self.salt,
            self.ephemeral_public,
            self.wrap_nonce,
            self.kdf_memory_kib,
            self.kdf_iterations,
            self.kdf_parallelism,
            len(self.wrapped_key),
        )
        body = (
            prefix
            + bytes(self.wrapped_key)
            + _META_LEN.pack(len(metadata_bytes))
            + metadata_bytes
        )
        header_len = len(body) + _HEADER_LEN.size + SIGNATURE_SIZE
        signature = self.signature if include_signature else bytes(SIGNATURE_SIZE)
        return body + _HEADER_LEN.pack(header_len) + signature

    def aad_bytes(self) -> bytes:
        """الترويسة كما تُستخدم في AAD والتوقيع: حقل التوقيع مصفّر."""
        return self.encode(include_signature=False)

    @property
    def header_len(self) -> int:
        return len(self.encode(include_signature=False))

    def signature_offset(self) -> int:
        return self.header_len - SIGNATURE_SIZE


def read_header(stream: BinaryIO) -> tuple[FileHeader, bytes]:
    """يقرأ الترويسة من تيار ثنائي ويعيد (الكائن، البايتات الخام كما في الملف)."""
    prefix = _read_exact(stream, _PREFIX.size, "بادئة الترويسة")
    (
        magic,
        version,
        suite_id,
        wrap_alg,
        flags,
        key_id_b,
        nonce,
        salt,
        ephemeral,
        wrap_nonce,
        kdf_mem,
        kdf_iter,
        kdf_par,
        wrapped_len,
    ) = _PREFIX.unpack(prefix)

    if magic != MAGIC:
        raise InvalidFormatError("الملف ليس ملفاً مشفراً بصيغة UCS1.")
    if version != VERSION:
        raise UnsupportedAlgorithmError(f"إصدار صيغة الملف ({version}) غير مدعوم.")
    if wrapped_len == 0 or wrapped_len > MAX_WRAPPED_KEY_SIZE:
        raise InvalidFormatError("طول المفتاح المغلف في الترويسة غير صالح.")

    wrapped = _read_exact(stream, wrapped_len, "المفتاح المغلف")
    meta_len_b = _read_exact(stream, _META_LEN.size, "طول البيانات الوصفية")
    (meta_len,) = _META_LEN.unpack(meta_len_b)
    if meta_len > MAX_METADATA_SIZE:
        raise InvalidFormatError("البيانات الوصفية في الترويسة أكبر من الحد المسموح.")
    meta_b = _read_exact(stream, meta_len, "البيانات الوصفية")
    header_len_b = _read_exact(stream, _HEADER_LEN.size, "طول الترويسة")
    (header_len,) = _HEADER_LEN.unpack(header_len_b)

    expected = len(prefix) + wrapped_len + _META_LEN.size + meta_len + _HEADER_LEN.size + SIGNATURE_SIZE
    if header_len != expected:
        raise InvalidFormatError("طول الترويسة غير متطابق مع محتواها (الملف قد يكون تالفاً).")

    signature = _read_exact(stream, SIGNATURE_SIZE, "حقل التوقيع")

    try:
        metadata = json.loads(meta_b.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidFormatError("تعذّر تحليل البيانات الوصفية في الترويسة.") from exc
    if not isinstance(metadata, dict):
        raise InvalidFormatError("البيانات الوصفية في الترويسة غير صالحة.")

    key_id = key_id_b.rstrip(b"\x00").decode("ascii", errors="strict")

    header = FileHeader(
        suite_id=suite_id,
        wrap_alg=wrap_alg,
        nonce=nonce,
        key_id=key_id,
        salt=salt,
        ephemeral_public=ephemeral,
        wrap_nonce=wrap_nonce,
        kdf_memory_kib=kdf_mem,
        kdf_iterations=kdf_iter,
        kdf_parallelism=kdf_par,
        wrapped_key=wrapped,
        metadata=metadata,
        flags=flags,
        signature=signature,
    )
    header.validate()
    raw = prefix + wrapped + meta_len_b + meta_b + header_len_b + signature
    return header, raw


def header_from_bytes(data: bytes) -> FileHeader:
    import io

    header, _ = read_header(io.BytesIO(data))
    return header
