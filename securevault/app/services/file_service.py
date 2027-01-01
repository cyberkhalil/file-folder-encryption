"""خدمة تشفير وفك تشفير الملفات بصيغة UCS1 (.ucs)."""
from __future__ import annotations

import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from ..core.cipher_engine import (
    ALG_AES_GCM,
    ALG_CHACHA20,
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    decrypt_stream,
    encrypt_stream,
)
from ..core.errors import (
    AuthenticationError,
    InvalidFormatError,
    KeyTypeMismatchError,
    OperationCancelled,
    SignatureError,
    UnsupportedAlgorithmError,
    ValidationError,
)
from ..core.file_format import (
    FLAG_SIGNED,
    SIGNATURE_SIZE,
    SUITE_AES_256_GCM,
    SUITE_CHACHA20_POLY1305,
    WRAP_PASSWORD,
    WRAP_RSA_OAEP,
    WRAP_X25519,
    FileHeader,
    read_header,
)
from ..core.hashing import StreamingHasher
from ..core.kdf import DEFAULT_ARGON2_PARAMS, Argon2Params
from ..core.key_exchange import (
    unwrap_with_password,
    unwrap_with_rsa,
    unwrap_with_x25519,
    wrap_with_password,
    wrap_with_rsa,
    wrap_with_x25519,
)
from ..core.key_material import (
    KEY_ED25519,
    KEY_RSA,
    KEY_X25519,
    load_private_key,
    load_public_key,
)
from ..core.signature import new_inline_hasher, sign_digest, verify_digest
from ..util import safe_filename, unique_path, utc_now_iso
from .common import (
    DecryptResult,
    EncryptResult,
    PrivateKeyRef,
    ProgressCallback,
    PublicKeyRef,
    SubProgress,
)

STREAM_CHUNK = 1024 * 1024

# ربط أسماء الخوارزميات (المستخدمة في الواجهة) بمعرّفات الترويسة
SUITE_NAME_TO_ID = {
    ALG_AES_GCM: SUITE_AES_256_GCM,
    ALG_CHACHA20: SUITE_CHACHA20_POLY1305,
}
SUITE_ID_TO_NAME = {v: k for k, v in SUITE_NAME_TO_ID.items()}


def _iso_from_timestamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelled()


class _HashingWriter:
    """غلاف لتيار كتابة يحدّث بصمة SHA-256 وعدّاد البايتات مع كل كتابة."""

    def __init__(self, stream: BinaryIO, hasher: StreamingHasher | None = None) -> None:
        self._stream = stream
        self._hasher = hasher
        self.written = 0

    def write(self, data: bytes) -> int:
        n = self._stream.write(data)
        self.written += len(data)
        if self._hasher is not None:
            self._hasher.update(data)
        return n if n is not None else len(data)

    def flush(self) -> None:
        self._stream.flush()


@dataclass
class FileInfo:
    """معلومات ترويسة ملف مشفر تُقرأ دون الحاجة لكلمة المرور أو المفتاح."""

    path: Path
    header: FileHeader
    header_len: int
    file_size: int
    content_size: int
    aad: bytes  # بايتات الترويسة كما استُخدمت في AAD (حقل التوقيع مصفّر)

    @property
    def suite_name(self) -> str:
        return SUITE_ID_TO_NAME.get(self.header.suite_id, self.header.suite_name)


@dataclass
class DecryptRawResult:
    header: FileHeader
    output_path: Path
    size: int
    sha256: str
    signature_status: str
    elapsed: float


class FileService:
    """تشفير وفك تشفير الملفات (والمجلدات عبر الأرشيف) بمعمارية تدفقية."""

    # ------------------------------------------------------------------ قراءة المعلومات
    def read_info(self, path: str | Path) -> FileInfo:
        path = Path(path)
        try:
            file_size = path.stat().st_size
            with path.open("rb") as fh:
                header, raw = read_header(fh)
        except FileNotFoundError as exc:
            raise ValidationError("الملف المحدد غير موجود.") from exc
        except IsADirectoryError as exc:
            raise ValidationError("المسار المحدد مجلد وليس ملفاً.") from exc
        except PermissionError as exc:
            raise ValidationError("لا توجد صلاحية لقراءة الملف المحدد.") from exc
        except OSError as exc:
            raise ValidationError("تعذّر قراءة الملف المحدد.") from exc
        header_len = len(raw)
        content_size = file_size - header_len
        if content_size < TAG_SIZE:
            raise InvalidFormatError("الملف المشفر مبتور أو تالف (لا يحتوي على محتوى مشفر كافٍ).")
        aad = raw[:-SIGNATURE_SIZE] + bytes(SIGNATURE_SIZE)
        return FileInfo(
            path=path,
            header=header,
            header_len=header_len,
            file_size=file_size,
            content_size=content_size,
            aad=aad,
        )

    # ------------------------------------------------------------------ التشفير
    def encrypt_file(
        self,
        source: str | Path,
        output: str | Path | None = None,
        *,
        password: str | None = None,
        recipient: PublicKeyRef | None = None,
        suite: str = ALG_AES_GCM,
        signer: PrivateKeyRef | None = None,
        argon_params: Argon2Params = DEFAULT_ARGON2_PARAMS,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
    ) -> EncryptResult:
        """يشفّر ملفاً واحداً وينتج ملفاً بامتداد .ucs (كتابة ذرية عبر ملف مؤقت)."""
        source = Path(source)
        if not source.is_file():
            raise ValidationError("الملف المطلوب تشفيره غير موجود.")
        if output is None:
            output = source.with_name(source.name + ".ucs")
        output = Path(output)
        st = source.stat()
        metadata: dict[str, Any] = {
            "name": source.name,
            "size": st.st_size,
            "kind": "file",
            "source_mtime": _iso_from_timestamp(st.st_mtime),
        }
        return self.encrypt_package(
            source,
            output,
            metadata=metadata,
            password=password,
            recipient=recipient,
            suite=suite,
            signer=signer,
            argon_params=argon_params,
            progress=progress,
            cancel_event=cancel_event,
        )

    def encrypt_package(
        self,
        source: str | Path,
        output: str | Path,
        *,
        metadata: dict[str, Any],
        password: str | None = None,
        recipient: PublicKeyRef | None = None,
        suite: str = ALG_AES_GCM,
        signer: PrivateKeyRef | None = None,
        argon_params: Argon2Params = DEFAULT_ARGON2_PARAMS,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
        lo: float = 0.0,
        hi: float = 100.0,
    ) -> EncryptResult:
        """يشفّر أي ملف (مثل أرشيف مجلد) إلى حزمة UCS1 مع ترويسة مخصصة."""
        began = time.perf_counter()
        sub = SubProgress(progress, lo, hi)
        source = Path(source)
        output = Path(output)
        if not source.is_file():
            raise ValidationError("الملف المصدر غير موجود.")
        if source.resolve() == output.resolve():
            raise ValidationError("لا يمكن أن يكون مسار المخرجات هو مسار المصدر نفسه.")
        if suite not in SUITE_NAME_TO_ID:
            raise UnsupportedAlgorithmError(f"خوارزمية التشفير ({suite}) غير مدعومة.")
        if (password is None) == (recipient is None):
            raise ValidationError("حدّد طريقة حماية واحدة: كلمة مرور أو مفتاحاً عاماً لمستلم.")
        if password is not None and not password:
            raise ValidationError("كلمة المرور لا يمكن أن تكون فارغة.")
        if recipient is not None and recipient.key_type not in (KEY_X25519, KEY_RSA):
            raise ValidationError("المفتاح العام المختار لا يصلح لتشفير الملفات (المطلوب X25519 أو RSA).")
        if signer is not None and signer.key_type != KEY_ED25519:
            raise ValidationError("التوقيع الرقمي يتطلب مفتاح Ed25519.")

        total = source.stat().st_size
        sub(0.0, "تجهيز مفتاح الجلسة...")
        session_key = secrets.token_bytes(KEY_SIZE)
        nonce = secrets.token_bytes(NONCE_SIZE)

        # 1) تغليف مفتاح الجلسة
        if password is not None:
            sub(0.01, "اشتقاق مفتاح الحماية من كلمة المرور (Argon2id)...")
            wrapped = wrap_with_password(session_key, password, argon_params)
            key_id = ""
        elif recipient is not None and recipient.key_type == KEY_X25519:
            public_key = load_public_key(KEY_X25519, recipient.pem)
            wrapped = wrap_with_x25519(session_key, public_key)  # type: ignore[arg-type]
            key_id = recipient.key_id
        else:
            assert recipient is not None
            public_key = load_public_key(KEY_RSA, recipient.pem)
            wrapped = wrap_with_rsa(session_key, public_key)  # type: ignore[arg-type]
            key_id = recipient.key_id

        # 2) تجهيز التوقيع الاختياري (Encrypt-then-Sign)
        sign_private = None
        meta = dict(metadata)
        meta.setdefault("created_at", utc_now_iso())
        if signer is not None:
            sign_private = load_private_key(KEY_ED25519, signer.pem)
            meta["signer_key_id"] = signer.key_id

        header = FileHeader(
            suite_id=SUITE_NAME_TO_ID[suite],
            wrap_alg=wrapped.wrap_alg,
            nonce=nonce,
            key_id=key_id,
            salt=wrapped.salt,
            ephemeral_public=wrapped.ephemeral_public,
            wrap_nonce=wrapped.wrap_nonce,
            kdf_memory_kib=wrapped.kdf_memory_kib,
            kdf_iterations=wrapped.kdf_iterations,
            kdf_parallelism=wrapped.kdf_parallelism,
            wrapped_key=wrapped.wrapped_key,
            metadata=meta,
            flags=FLAG_SIGNED if sign_private is not None else 0,
        )
        aad = header.aad_bytes()
        hasher = new_inline_hasher(aad) if sign_private is not None else None

        sub(0.05, "تشفير المحتوى...")
        output.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(output.parent), prefix="." + output.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh, source.open("rb") as src:
                fh.write(aad)
                sink = _HashingWriter(fh, hasher)
                encrypt_stream(
                    suite,
                    session_key,
                    nonce,
                    aad,
                    src,
                    sink,  # type: ignore[arg-type]
                    cancel_event=cancel_event,
                    on_plain_bytes=_byte_progress(sub, total, 0.05, 0.93, "جاري تشفير المحتوى..."),
                )
                if sign_private is not None:
                    _check_cancel(cancel_event)
                    sub(0.97, "حساب البصمة والتوقيع الرقمي...")
                    assert hasher is not None
                    signature = sign_digest(sign_private, hasher.digest())
                    fh.seek(len(aad) - SIGNATURE_SIZE)
                    fh.write(signature)
                    fh.seek(0, os.SEEK_END)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, output)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

        out_size = output.stat().st_size
        sub(1.0, "تم التشفير بنجاح.")
        return EncryptResult(
            output_path=output,
            original_name=str(meta.get("name", source.name)),
            output_size=out_size,
            suite=suite,
            wrap_alg=wrapped.wrap_alg,
            signed=sign_private is not None,
            elapsed=time.perf_counter() - began,
        )

    # ------------------------------------------------------------------ فك التشفير
    def _unwrap_session_key(
        self,
        header: FileHeader,
        password: str | None,
        private_key: PrivateKeyRef | None,
    ) -> bytes:
        if header.wrap_alg == WRAP_PASSWORD:
            if not password:
                raise ValidationError("هذا الملف محمي بكلمة مرور. أدخل كلمة المرور لفك التشفير.")
            return unwrap_with_password(
                header.wrapped_key,
                password,
                salt=header.salt,
                wrap_nonce=header.wrap_nonce,
                memory_kib=header.kdf_memory_kib,
                iterations=header.kdf_iterations,
                parallelism=header.kdf_parallelism,
            )
        if header.wrap_alg in (WRAP_X25519, WRAP_RSA_OAEP):
            if private_key is None:
                raise ValidationError("هذا الملف مشفّر بمفتاح عام. اختر المفتاح الخاص المناسب لفك التشفير.")
            expected_type = KEY_X25519 if header.wrap_alg == WRAP_X25519 else KEY_RSA
            if private_key.key_type != expected_type:
                raise KeyTypeMismatchError(f"هذا الملف يتطلب مفتاحاً خاصاً من نوع {expected_type}.")
            if header.key_id and private_key.key_id and header.key_id != private_key.key_id:
                raise AuthenticationError(
                    "المفتاح الخاص المختار لا يطابق معرّف المفتاح الموجود في ترويسة الملف."
                )
            private_obj = load_private_key(expected_type, private_key.pem)
            if header.wrap_alg == WRAP_X25519:
                return unwrap_with_x25519(
                    header.wrapped_key,
                    private_obj,  # type: ignore[arg-type]
                    salt=header.salt,
                    wrap_nonce=header.wrap_nonce,
                    ephemeral_public=header.ephemeral_public,
                )
            return unwrap_with_rsa(header.wrapped_key, private_obj)  # type: ignore[arg-type]
        raise UnsupportedAlgorithmError("طريقة تغليف المفتاح في الترويسة غير مدعومة.")

    def _verify_inline_signature(
        self,
        info: FileInfo,
        verify_key: PublicKeyRef,
        sub: SubProgress,
        cancel_event: threading.Event | None,
    ) -> None:
        header = info.header
        if verify_key.key_type != KEY_ED25519:
            raise SignatureError("مفتاح التحقق من التوقيع يجب أن يكون من نوع Ed25519.")
        expected_signer = str(header.metadata.get("signer_key_id", ""))
        if expected_signer and verify_key.key_id and verify_key.key_id != expected_signer:
            raise SignatureError(
                "المفتاح العام المقدم لا يطابق المفتاح الذي وُقّعت به الحزمة (مفتاح غير موثوق)."
            )
        public_obj = load_public_key(KEY_ED25519, verify_key.pem)
        hasher = new_inline_hasher(info.aad)
        with info.path.open("rb") as fh:
            fh.seek(info.header_len)
            remaining = info.content_size
            done = 0
            while remaining > 0:
                _check_cancel(cancel_event)
                chunk = fh.read(min(STREAM_CHUNK, remaining))
                if not chunk:
                    raise InvalidFormatError("الملف المشفر مبتور أو تالف.")
                hasher.update(chunk)
                remaining -= len(chunk)
                done += len(chunk)
                sub(0.09 * (done / info.content_size) if info.content_size else 0.09,
                    "التحقق من التوقيع الرقمي المضمن...")
        if not verify_digest(public_obj, header.signature, hasher.digest()):  # type: ignore[arg-type]
            raise SignatureError(
                "فشل التحقق من التوقيع الرقمي المضمن: الملف تعرّض للتعديل أو أن التوقيع غير صالح."
            )

    def _decrypt_core(
        self,
        info: FileInfo,
        dest: Path,
        *,
        password: str | None,
        private_key: PrivateKeyRef | None,
        verify_key: PublicKeyRef | None,
        progress: ProgressCallback,
        cancel_event: threading.Event | None,
        lo: float,
        hi: float,
    ) -> tuple[int, str, str]:
        """يفك تشفير الحزمة إلى dest ذرياً. يعيد (الحجم، بصمة النص الأصلي، حالة التوقيع)."""
        header = info.header
        sub = SubProgress(progress, lo, hi)
        signature_status = "none"

        if header.is_signed:
            if verify_key is not None:
                sub(0.0, "التحقق من التوقيع الرقمي المضمن...")
                self._verify_inline_signature(info, verify_key, sub, cancel_event)
                signature_status = "verified"
                sub(0.10, "التوقيع الرقمي المضمن صحيح.")
            else:
                signature_status = "unverified"
        elif verify_key is not None:
            signature_status = "not_signed"

        sub(0.10, "استعادة مفتاح الجلسة...")
        session_key = self._unwrap_session_key(header, password, private_key)
        _check_cancel(cancel_event)

        suite = SUITE_ID_TO_NAME.get(header.suite_id)
        if suite is None:
            raise UnsupportedAlgorithmError("خوارزمية تشفير المحتوى في الترويسة غير مدعومة.")

        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix="." + dest.name + ".", suffix=".tmp")
        plain_hasher = StreamingHasher()
        total_for_progress = max(info.content_size - TAG_SIZE, 1)
        try:
            with os.fdopen(fd, "wb") as fh, info.path.open("rb") as src:
                src.seek(info.header_len)
                sink = _HashingWriter(fh, plain_hasher)
                decrypted = decrypt_stream(
                    suite,
                    session_key,
                    header.nonce,
                    info.aad,
                    src,
                    sink,  # type: ignore[arg-type]
                    content_size=info.content_size,
                    cancel_event=cancel_event,
                    on_plain_bytes=_byte_progress(sub, total_for_progress, 0.10, 0.99, "جاري فك تشفير المحتوى..."),
                )
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, dest)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        sub(1.0, "تم فك التشفير بنجاح.")
        return decrypted, plain_hasher.hexdigest(), signature_status

    def decrypt_to_path(
        self,
        source: str | Path,
        dest_path: str | Path,
        *,
        password: str | None = None,
        private_key: PrivateKeyRef | None = None,
        verify_key: PublicKeyRef | None = None,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
        lo: float = 0.0,
        hi: float = 100.0,
    ) -> DecryptRawResult:
        """يفك تشفير ملف .ucs إلى مسار محدد (يُستخدم أيضاً لاستعادة أرشيف المجلدات)."""
        began = time.perf_counter()
        info = self.read_info(source)
        dest = Path(dest_path)
        size, digest, sig_status = self._decrypt_core(
            info,
            dest,
            password=password,
            private_key=private_key,
            verify_key=verify_key,
            progress=progress,
            cancel_event=cancel_event,
            lo=lo,
            hi=hi,
        )
        return DecryptRawResult(
            header=info.header,
            output_path=dest,
            size=size,
            sha256=digest,
            signature_status=sig_status,
            elapsed=time.perf_counter() - began,
        )

    def decrypt_file(
        self,
        source: str | Path,
        output_dir: str | Path | None = None,
        *,
        output_name: str | None = None,
        password: str | None = None,
        private_key: PrivateKeyRef | None = None,
        verify_key: PublicKeyRef | None = None,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
    ) -> DecryptResult:
        """يفك تشفير ملف .ucs ويستعيد الاسم الأصلي المخزن في الترويسة (مع لاحقة رقمية عند التعارض)."""
        began = time.perf_counter()
        info = self.read_info(source)
        base_dir = Path(output_dir) if output_dir is not None else info.path.parent
        if output_name:
            name = safe_filename(output_name)
        else:
            name = safe_filename(info.header.original_name, fallback="decrypted_file")
        dest = unique_path(base_dir / name)
        size, digest, sig_status = self._decrypt_core(
            info,
            dest,
            password=password,
            private_key=private_key,
            verify_key=verify_key,
            progress=progress,
            cancel_event=cancel_event,
            lo=0.0,
            hi=100.0,
        )
        return DecryptResult(
            output_path=dest,
            original_name=info.header.original_name or name,
            size=size,
            sha256=digest,
            signed=info.header.is_signed,
            signature_status=sig_status,
            suite=SUITE_ID_TO_NAME.get(info.header.suite_id, info.header.suite_name),
            wrap_alg=info.header.wrap_alg,
            elapsed=time.perf_counter() - began,
        )


def _byte_progress(
    sub: SubProgress,
    total: int,
    frac_start: float,
    frac_end: float,
    message: str,
):
    """ينشئ دالة تحديث تقدم من عدد البايتات المعالجة."""

    span = frac_end - frac_start

    def callback(processed: int) -> None:
        ratio = (processed / total) if total > 0 else 1.0
        if ratio > 1.0:
            ratio = 1.0
        sub(frac_start + span * ratio, message)

    return callback
