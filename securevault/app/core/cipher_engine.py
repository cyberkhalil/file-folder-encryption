"""محرك التشفير التدفقي المعتمد (AEAD) لخوارزميتي AES-256-GCM و ChaCha20-Poly1305.

- AES-256-GCM: تيار GCM واحد (update ثم finalize) مع استخدام الترويسة كبيانات إضافية (AAD)،
  ويُخزَّن وسم المصادقة (16 بايت) في نهاية النص المشفر.
- ChaCha20-Poly1305 (RFC 8439): لتشفير الملفات الكبيرة بذاكرة ثابتة دون تحميلها كاملة،
  يُقسَّم المحتوى إلى كتل بحجم 1 ميجابايت، وتُشفَّر كل كتلة بعملية AEAD مستقلة
  (ChaCha20Poly1305) بقيمة Nonce مشتقة من Nonce الأساسي ورقم الكتلة، مع ربط AAD
  بالترويسة ورقم الكتلة وعلم "الكتلة الأخيرة". كل سجل = نص مشفر للكتلة + وسم 16 بايت.
  لا يُقبل فك التشفير إلا بعد نجاح التحقق من وسم كل الكتل.
"""
from __future__ import annotations

import os
import struct
import threading
from typing import BinaryIO, Callable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .errors import (
    AuthenticationError,
    InvalidFormatError,
    OperationCancelled,
    UnsupportedAlgorithmError,
)

ALG_AES_GCM = "AES-256-GCM"
ALG_CHACHA20 = "ChaCha20-Poly1305"

TAG_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
CHUNK_SIZE = 1024 * 1024  # 1 MiB

_CHUNK_AAD_PREFIX = b"UCS1-CHUNK-v1\x00"

ProgressBytes = Optional[Callable[[int], None]]


def _check_cancel(cancel_event: Optional[threading.Event]) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelled()


def _chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    """Nonce الكتلة = أول 8 بايت من Nonce الأساسي + رقم الكتلة (4 بايت، كبير النهاية)."""
    if index >= 2**32:
        raise ValueError("عدد كتل الملف يتجاوز الحد المدعوم.")
    return base_nonce[:8] + struct.pack(">I", index)


def _chunk_aad(header_aad: bytes, index: int, is_final: bool) -> bytes:
    return _CHUNK_AAD_PREFIX + header_aad + struct.pack(">Q?", index, is_final)


# ============================================================================ التشفير
def encrypt_stream(
    algorithm: str,
    key: bytes,
    nonce: bytes,
    header_aad: bytes,
    source: BinaryIO,
    sink: BinaryIO,
    *,
    cancel_event: Optional[threading.Event] = None,
    on_plain_bytes: ProgressBytes = None,
) -> int:
    """يشفّر source إلى sink ويعيد عدد البايتات المكتوبة في sink (نص مشفر + أوسمة/وسم)."""
    if len(key) != KEY_SIZE:
        raise ValueError("مفتاح تشفير المحتوى يجب أن يكون بطول 256 بت.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("قيمة Nonce يجب أن تكون بطول 96 بت.")

    if algorithm == ALG_AES_GCM:
        return _encrypt_aes_gcm(key, nonce, header_aad, source, sink, cancel_event, on_plain_bytes)
    if algorithm == ALG_CHACHA20:
        return _encrypt_chacha20(key, nonce, header_aad, source, sink, cancel_event, on_plain_bytes)
    raise UnsupportedAlgorithmError(f"خوارزمية التشفير ({algorithm}) غير مدعومة.")


def _encrypt_aes_gcm(key, nonce, header_aad, source, sink, cancel_event, on_plain_bytes) -> int:
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header_aad)
    written = 0
    processed = 0
    while True:
        _check_cancel(cancel_event)
        chunk = source.read(CHUNK_SIZE)
        if not chunk:
            break
        chunk = bytes(chunk)
        out = encryptor.update(chunk)
        if out:
            sink.write(out)
            written += len(out)
        processed += len(chunk)
        if on_plain_bytes is not None:
            on_plain_bytes(processed)
    encryptor.finalize()
    tag = encryptor.tag
    sink.write(tag)
    written += len(tag)
    return written


def _encrypt_chacha20(key, nonce, header_aad, source, sink, cancel_event, on_plain_bytes) -> int:
    aead = ChaCha20Poly1305(key)
    written = 0
    processed = 0
    index = 0
    chunk = bytes(source.read(CHUNK_SIZE))
    while True:
        _check_cancel(cancel_event)
        next_chunk = bytes(source.read(CHUNK_SIZE))
        is_final = len(next_chunk) == 0
        aad = _chunk_aad(header_aad, index, is_final)
        record = aead.encrypt(_chunk_nonce(nonce, index), chunk, aad)
        sink.write(record)
        written += len(record)
        processed += len(chunk)
        if on_plain_bytes is not None:
            on_plain_bytes(processed)
        if is_final:
            break
        chunk = next_chunk
        index += 1
    return written


# ============================================================================ فك التشفير
def decrypt_stream(
    algorithm: str,
    key: bytes,
    nonce: bytes,
    header_aad: bytes,
    source: BinaryIO,
    sink: BinaryIO,
    *,
    content_size: int,
    cancel_event: Optional[threading.Event] = None,
    on_plain_bytes: ProgressBytes = None,
) -> int:
    """يفك تشفير محتوى بحجم content_size بايت من source إلى sink.

    لا يُعتبر الناتج صالحاً إلا بعد انتهاء الدالة بنجاح؛ عند فشل المصادقة تُطرح AuthenticationError.
    يعيد عدد بايتات النص الأصلي المكتوبة.
    """
    if len(key) != KEY_SIZE:
        raise ValueError("مفتاح تشفير المحتوى يجب أن يكون بطول 256 بت.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("قيمة Nonce يجب أن تكون بطول 96 بت.")

    if algorithm == ALG_AES_GCM:
        return _decrypt_aes_gcm(key, nonce, header_aad, source, sink, content_size, cancel_event, on_plain_bytes)
    if algorithm == ALG_CHACHA20:
        return _decrypt_chacha20(key, nonce, header_aad, source, sink, content_size, cancel_event, on_plain_bytes)
    raise UnsupportedAlgorithmError(f"خوارزمية التشفير ({algorithm}) غير مدعومة.")


def _decrypt_aes_gcm(key, nonce, header_aad, source, sink, content_size, cancel_event, on_plain_bytes) -> int:
    if content_size < TAG_SIZE:
        raise InvalidFormatError("النص المشفر مبتور أو تالف.")
    start = source.tell()
    ciphertext_len = content_size - TAG_SIZE
    # قراءة وسم المصادقة من نهاية المقطع ثم العودة إلى بداية النص المشفر
    source.seek(start + ciphertext_len)
    tag = source.read(TAG_SIZE)
    if len(tag) != TAG_SIZE:
        raise InvalidFormatError("تعذّر قراءة وسم المصادقة (الملف مبتور).")
    source.seek(start)

    try:
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(header_aad)
        remaining = ciphertext_len
        processed = 0
        while remaining > 0:
            _check_cancel(cancel_event)
            chunk = source.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise InvalidFormatError("الملف المشفر مبتور.")
            chunk = bytes(chunk)
            out = decryptor.update(chunk)
            if out:
                sink.write(out)
            remaining -= len(chunk)
            processed += len(chunk)
            if on_plain_bytes is not None:
                on_plain_bytes(processed)
        decryptor.finalize()
        return ciphertext_len
    except InvalidTag as exc:
        raise AuthenticationError(
            "فشل التحقق من سلامة الملف: النص المشفر أو الترويسة تعرّضت للتعديل، أو أن مفتاح الجلسة غير صحيح."
        ) from exc


def _read_record(source: BinaryIO, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        piece = source.read(size - len(buf))
        if not piece:
            break
        buf.extend(piece)
    return bytes(buf)


def _decrypt_chacha20(key, nonce, header_aad, source, sink, content_size, cancel_event, on_plain_bytes) -> int:
    aead = ChaCha20Poly1305(key)
    record_size = CHUNK_SIZE + TAG_SIZE
    plain_written = 0

    def fail():
        raise AuthenticationError(
            "فشل التحقق من سلامة الملف: النص المشفر أو الترويسة تعرّضت للتعديل، أو أن مفتاح الجلسة غير صحيح."
        )

    # يجب أن يتكون المحتوى من سجل واحد على الأقل (حتى للملف الفارغ: وسم فقط)
    if content_size < TAG_SIZE:
        raise InvalidFormatError("النص المشفر مبتور أو تالف.")

    consumed = 0
    record = _read_record(source, min(record_size, content_size))
    consumed += len(record)
    index = 0
    while True:
        _check_cancel(cancel_event)
        next_record = _read_record(source, min(record_size, content_size - consumed))
        consumed += len(next_record)
        is_final = len(next_record) == 0
        if len(record) < TAG_SIZE:
            raise InvalidFormatError("النص المشفر مبتور أو تالف.")
        aad = _chunk_aad(header_aad, index, is_final)
        try:
            plain = aead.decrypt(_chunk_nonce(nonce, index), record, aad)
        except (InvalidTag, ValueError):
            fail()
        sink.write(plain)
        plain_written += len(plain)
        if on_plain_bytes is not None:
            on_plain_bytes(plain_written)
        if is_final:
            break
        record = next_record
        index += 1
    return plain_written
