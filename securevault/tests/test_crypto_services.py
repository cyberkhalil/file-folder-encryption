"""اختبارات حالات TC01–TC12: التشفير، فك التشفير، المجلدات، التوقيع، المفاتيح، والبصمات."""
from __future__ import annotations

import hashlib
import json
import os
import zipfile
from pathlib import Path

import pytest

from app.context import AppContext
from app.core.cipher_engine import ALG_AES_GCM, ALG_CHACHA20
from app.core.errors import (
    AuthenticationError,
    InvalidFormatError,
    KeyStoreLockedError,
    PublicKeyImportError,
    SecureVaultError,
    SignatureError,
    ValidationError,
    WrongPasswordError,
)
from app.core.kdf import Argon2Params
from app.core.key_material import KEY_ED25519, KEY_RSA, KEY_X25519
from app.core.signature import SIG_FORMAT, sign_file_metadata
from app.services.common import PrivateKeyRef, PublicKeyRef
from app.storage.settings import SettingsStore

from conftest import unlock_new_keystore


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _generate_keys(ctx: AppContext) -> dict[str, str]:
    """يولّد زوج مفاتيح لكل نوع داخل خزنة مفتوحة، ويعيد معرّفاتها."""
    return {
        KEY_X25519: ctx.key_service.generate_key(KEY_X25519, "تبادل X25519").key_id,
        KEY_ED25519: ctx.key_service.generate_key(KEY_ED25519, "توقيع Ed25519").key_id,
        KEY_RSA: ctx.key_service.generate_key(KEY_RSA, "مفتاح RSA", 3072).key_id,
    }


# ============================================================================ TC01
@pytest.mark.parametrize("suite", [ALG_AES_GCM, ALG_CHACHA20])
def test_tc01_encrypt_decrypt_text_file_password(ctx: AppContext, tmp_path: Path, fast_params, suite: str) -> None:
    source = tmp_path / "تقرير سري.txt"
    content = ("SecureVault اختبار عربي وإنجليزي 12345\n" * 400).encode("utf-8")
    source.write_bytes(content)
    encrypted = tmp_path / (source.name + ".ucs")

    result = ctx.file_service.encrypt_file(
        source, encrypted, password="Str0ng#Pass!2027", suite=suite, argon_params=fast_params
    )
    assert result.output_path == encrypted
    assert encrypted.is_file()
    assert encrypted.stat().st_size > len(content)
    assert encrypted.read_bytes()[:4] == b"UCS1"
    assert content not in encrypted.read_bytes()

    info = ctx.file_service.read_info(encrypted)
    assert info.header.original_name == source.name
    assert info.header.original_size == len(content)
    assert info.suite_name == suite

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    decrypted = ctx.file_service.decrypt_file(encrypted, out_dir, password="Str0ng#Pass!2027")
    assert decrypted.output_path == out_dir / source.name
    assert decrypted.output_path.read_bytes() == content
    assert decrypted.sha256 == _sha256(source)
    assert decrypted.signature_status == "none"
    assert decrypted.signed is False


def test_tc01_encrypt_decrypt_with_recipient_keys(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    ids = _generate_keys(ctx)
    source = tmp_path / "secret.bin"
    payload = os.urandom(4096)
    source.write_bytes(payload)

    for key_type in (KEY_X25519, KEY_RSA):
        recipient = ctx.key_service.get_recipient(ids[key_type])
        encrypted = tmp_path / f"secret-{key_type}.ucs"
        ctx.file_service.encrypt_file(source, encrypted, recipient=recipient, argon_params=fast_params)
        info = ctx.file_service.read_info(encrypted)
        assert info.header.key_id == ids[key_type]
        assert info.header.wrap_alg in (2, 3)
        private_ref = ctx.key_service.get_private_key(ids[key_type])
        out_dir = tmp_path / f"out-{key_type}"
        out_dir.mkdir()
        decrypted = ctx.file_service.decrypt_file(encrypted, out_dir, private_key=private_ref)
        assert decrypted.output_path.read_bytes() == payload


def test_tc02_large_file_chacha20_streaming(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    # ملف متعدد الكتل (> 3 × 1 ميجابايت) لاختبار التشفير التدفقي لكلتا الخوارزميتين
    source = tmp_path / "large.bin"
    chunk = os.urandom(1024 * 1024)
    with source.open("wb") as fh:
        for i in range(5):
            fh.write(bytes([i]) * 1024 + chunk[1024:])
    size = source.stat().st_size
    assert size > 4 * 1024 * 1024

    for suite in (ALG_AES_GCM, ALG_CHACHA20):
        encrypted = tmp_path / f"large-{suite}.ucs"
        progress_events: list[float] = []
        result = ctx.file_service.encrypt_file(
            source,
            encrypted,
            password="Str0ng#Pass!2027",
            suite=suite,
            argon_params=fast_params,
            progress=lambda pct, msg: progress_events.append(pct),
        )
        assert result.output_size == encrypted.stat().st_size
        assert progress_events and progress_events[-1] == 100.0
        assert any(0 < p < 100 for p in progress_events)

        out_dir = tmp_path / f"out-{suite}"
        out_dir.mkdir()
        dec = ctx.file_service.decrypt_file(encrypted, out_dir, password="Str0ng#Pass!2027")
        assert dec.size == size
        assert dec.sha256 == _sha256(source)


def test_tc02_cancel_encryption_leaves_no_output(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    import threading

    source = tmp_path / "cancel.bin"
    source.write_bytes(os.urandom(1024 * 512))
    encrypted = tmp_path / "cancel.bin.ucs"
    event = threading.Event()
    event.set()
    with pytest.raises(SecureVaultError):
        ctx.file_service.encrypt_file(
            source, encrypted, password="Str0ng#Pass!2027", argon_params=fast_params, cancel_event=event
        )
    assert not encrypted.exists()


# ============================================================================ TC03
def test_tc03_folder_nested_arabic_names(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    folder = tmp_path / "مشروع التخرج"
    (folder / "تقارير" / "الفصل الأول").mkdir(parents=True)
    (folder / "صور").mkdir()
    (folder / "مجلد فارغ").mkdir()
    (folder / "ملف رئيسي.txt").write_text("المحتوى الرئيسي", encoding="utf-8")
    (folder / "تقارير" / "الفصل الأول" / "التقرير النهائي.txt").write_text("نص عربي", encoding="utf-8")
    (folder / "صور" / "صورة.png").write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(2048))
    (folder / "ملف فارغ.dat").write_bytes(b"")

    encrypted = tmp_path / "مشروع التخرج.ucsf"
    result = ctx.folder_service.encrypt_folder(
        folder, encrypted, password="Str0ng#Pass!2027", suite=ALG_CHACHA20, argon_params=fast_params
    )
    assert result.output_path == encrypted
    assert result.original_name == folder.name
    info = ctx.file_service.read_info(encrypted)
    assert info.header.kind == "folder"
    assert info.header.metadata["file_count"] == 4
    assert info.header.metadata["dir_count"] >= 3

    out_dir = tmp_path / "restore"
    out_dir.mkdir()
    dec = ctx.folder_service.decrypt_folder(encrypted, out_dir, password="Str0ng#Pass!2027")
    restored = dec.output_path
    assert restored.name == folder.name
    assert dec.signature_status == "none"

    def tree(root: Path) -> dict[str, bytes | None]:
        result_map: dict[str, bytes | None] = {}
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root).as_posix()
            result_map[rel] = path.read_bytes() if path.is_file() else None
        return result_map

    assert tree(restored) == tree(folder)


def test_tc03_folder_decrypt_rejects_non_folder_and_encrypted_folder_path_traversal(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "a.txt").write_text("a", encoding="utf-8")
    encrypted = tmp_path / "folder.ucsf"
    ctx.folder_service.encrypt_folder(folder, encrypted, password="Str0ng#Pass!2027", argon_params=fast_params)
    # محاولة حفظ الحزمة داخل المجلد نفسه مرفوضة
    with pytest.raises(ValidationError):
        ctx.folder_service.encrypt_folder(folder, folder / "inside.ucsf", password="x" * 10, argon_params=fast_params)
    # فك تشفير حزمة مجلد عبر خدمة الملفات العادية مرفوض (ليس ملفاً عادياً)
    with pytest.raises(ValidationError):
        ctx.folder_service.decrypt_folder(tmp_path / "file.ucs", tmp_path / "out")
    # ملف عادي لا يُقبل كحزمة مجلد
    plain = tmp_path / "plain.txt"
    plain.write_text("hello", encoding="utf-8")
    normal = tmp_path / "plain.txt.ucs"
    ctx.file_service.encrypt_file(plain, normal, password="Str0ng#Pass!2027", argon_params=fast_params)
    with pytest.raises(ValidationError):
        ctx.folder_service.decrypt_folder(normal, tmp_path / "out2")


# ============================================================================ TC04
def test_tc04_wrong_private_key_fails_without_output(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    ids = _generate_keys(ctx)
    source = tmp_path / "doc.txt"
    source.write_bytes(b"confidential data " * 100)

    for key_type in (KEY_X25519, KEY_RSA):
        recipient = ctx.key_service.get_recipient(ids[key_type])
        encrypted = tmp_path / f"doc-{key_type}.ucs"
        ctx.file_service.encrypt_file(source, encrypted, recipient=recipient, argon_params=fast_params)

        # مفتاح خاص مختلف من النوع نفسه
        wrong_id = ctx.key_service.generate_key(key_type, "مفتاح خاطئ").key_id
        wrong_ref = ctx.key_service.get_private_key(wrong_id)
        out_dir = tmp_path / f"out-wrong-{key_type}"
        out_dir.mkdir()
        with pytest.raises(AuthenticationError):
            ctx.file_service.decrypt_file(encrypted, out_dir, private_key=wrong_ref)
        assert list(out_dir.iterdir()) == []


def test_tc04_wrong_key_type_rejected(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    ids = _generate_keys(ctx)
    source = tmp_path / "doc.txt"
    source.write_bytes(b"hello" * 50)
    encrypted = tmp_path / "doc.ucs"
    ctx.file_service.encrypt_file(
        source, encrypted, recipient=ctx.key_service.get_recipient(ids[KEY_X25519]), argon_params=fast_params
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    rsa_ref = ctx.key_service.get_private_key(ids[KEY_RSA])
    with pytest.raises(SecureVaultError):
        ctx.file_service.decrypt_file(encrypted, out_dir, private_key=rsa_ref)
    assert list(out_dir.iterdir()) == []


# ============================================================================ TC05
def test_tc05_wrong_password_fails_and_leaves_no_plaintext(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    source = tmp_path / "note.txt"
    source.write_bytes(b"secret note " * 200)
    encrypted = tmp_path / "note.txt.ucs"
    ctx.file_service.encrypt_file(source, encrypted, password="Correct#Pass1", argon_params=fast_params)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with pytest.raises(AuthenticationError):
        ctx.file_service.decrypt_file(encrypted, out_dir, password="Wrong#Pass1")
    assert list(out_dir.iterdir()) == []
    # لا توجد ملفات مؤقتة متبقية
    assert not any(p.suffix == ".tmp" for p in out_dir.iterdir())


# ============================================================================ TC06
@pytest.mark.parametrize("suite", [ALG_AES_GCM, ALG_CHACHA20])
def test_tc06_tampering_detected(ctx: AppContext, tmp_path: Path, fast_params, suite: str) -> None:
    source = tmp_path / "data.bin"
    content = os.urandom(200_000)
    source.write_bytes(content)
    encrypted = tmp_path / "data.bin.ucs"
    ctx.file_service.encrypt_file(
        source, encrypted, password="Correct#Pass1", suite=suite, argon_params=fast_params
    )
    info = ctx.file_service.read_info(encrypted)
    original = encrypted.read_bytes()

    def assert_rejected(blob: bytes, label: str) -> None:
        tampered = tmp_path / f"tampered-{label}.ucs"
        tampered.write_bytes(blob)
        out_dir = tmp_path / f"out-{label}"
        out_dir.mkdir()
        with pytest.raises(SecureVaultError):
            ctx.file_service.decrypt_file(tampered, out_dir, password="Correct#Pass1")
        assert list(out_dir.iterdir()) == []

    # تعديل بايت في النص المشفر
    pos = info.header_len + 10
    blob = bytearray(original)
    blob[pos] ^= 0x01
    assert_rejected(bytes(blob), "ciphertext")

    # تعديل وسم المصادقة (آخر بايت)
    blob = bytearray(original)
    blob[-1] ^= 0x80
    assert_rejected(bytes(blob), "tag")

    # تعديل بايت في الترويسة (اسم الملف الأصلي)
    blob = bytearray(original)
    idx = blob.find("data.bin".encode("ascii"))
    assert idx > 0
    blob[idx] ^= 0x01
    assert_rejected(bytes(blob), "header")

    # اقتطاع الملف
    assert_rejected(original[:-5], "truncated")

    # رأس غير صالح
    bad = tmp_path / "bad.ucs"
    bad.write_bytes(b"XXXX" + original[4:])
    with pytest.raises(InvalidFormatError):
        ctx.file_service.read_info(bad)


def test_tc06_inline_signature_tampering_and_verification(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    ids = _generate_keys(ctx)
    signer = ctx.key_service.get_signing_key(ids[KEY_ED25519])
    verify_key = ctx.key_service.get_verification_key(ids[KEY_ED25519])
    source = tmp_path / "signed.txt"
    source.write_bytes(b"signed payload " * 500)
    encrypted = tmp_path / "signed.txt.ucs"
    res = ctx.file_service.encrypt_file(
        source, encrypted, password="Correct#Pass1", signer=signer, argon_params=fast_params
    )
    assert res.signed is True

    out_dir = tmp_path / "out1"
    out_dir.mkdir()
    dec = ctx.file_service.decrypt_file(encrypted, out_dir, password="Correct#Pass1", verify_key=verify_key)
    assert dec.signature_status == "verified"
    assert dec.output_path.read_bytes() == source.read_bytes()

    # بدون تقديم مفتاح التحقق: تُستعاد ولكن التوقيع غير مُتحقق منه
    out_dir2 = tmp_path / "out2"
    out_dir2.mkdir()
    dec2 = ctx.file_service.decrypt_file(encrypted, out_dir2, password="Correct#Pass1")
    assert dec2.signature_status == "unverified"

    # مفتاح تحقق من نوع خاطئ
    with pytest.raises(SignatureError):
        ctx.file_service.decrypt_file(
            encrypted, tmp_path / "out3", password="Correct#Pass1",
            verify_key=ctx.key_service.get_recipient(ids[KEY_X25519]),
        )

    # تعديل التوقيع المضمن
    info = ctx.file_service.read_info(encrypted)
    blob = bytearray(encrypted.read_bytes())
    sig_offset = info.header_len - 64
    blob[sig_offset] ^= 0x01
    tampered = tmp_path / "tampered-sig.ucs"
    tampered.write_bytes(bytes(blob))
    out_dir4 = tmp_path / "out4"
    out_dir4.mkdir()
    with pytest.raises(SignatureError):
        ctx.file_service.decrypt_file(tampered, out_dir4, password="Correct#Pass1", verify_key=verify_key)
    assert list(out_dir4.iterdir()) == []


# ============================================================================ TC07–TC09
def _setup_signing(ctx: AppContext):
    unlock_new_keystore(ctx)
    sign_id = ctx.key_service.generate_key(KEY_ED25519, "موقّع").key_id
    return sign_id


def test_tc07_sign_and_verify_file(ctx: AppContext, tmp_path: Path) -> None:
    sign_id = _setup_signing(ctx)
    signer = ctx.key_service.get_signing_key(sign_id)
    verify_key = ctx.key_service.get_verification_key(sign_id)
    target = tmp_path / "عقد.txt"
    target.write_text("نص العقد " * 1000, encoding="utf-8")

    result = ctx.sign_service.sign_file(target, signer)
    sig_path = Path(str(target) + ".sig")
    assert result.sig_path == sig_path
    assert sig_path.is_file()
    doc = json.loads(sig_path.read_text(encoding="utf-8"))
    assert doc["format"] == SIG_FORMAT
    assert doc["algorithm"] == "Ed25519"
    assert doc["sha256"] == _sha256(target)
    assert doc["fingerprint_sha256"] == signer.fingerprint

    report = ctx.sign_service.verify_file(target, sig_path, verify_key)
    assert report.valid is True
    assert report.status == "valid"
    assert report.actual_sha256 == _sha256(target)
    assert report.expected_sha256 == _sha256(target)


def test_tc08_modified_after_signing(ctx: AppContext, tmp_path: Path) -> None:
    sign_id = _setup_signing(ctx)
    signer = ctx.key_service.get_signing_key(sign_id)
    verify_key = ctx.key_service.get_verification_key(sign_id)
    target = tmp_path / "doc.txt"
    target.write_bytes(b"original content " * 100)
    result = ctx.sign_service.sign_file(target, signer)

    blob = bytearray(target.read_bytes())
    blob[0] ^= 0x01
    target.write_bytes(bytes(blob))
    report = ctx.sign_service.verify_file(target, result.sig_path, verify_key)
    assert report.valid is False
    assert report.status == "file_modified"
    assert report.actual_sha256 != report.expected_sha256


def test_tc09_unknown_public_key_and_tampered_sig(ctx: AppContext, tmp_path: Path) -> None:
    sign_id = _setup_signing(ctx)
    other_id = ctx.key_service.generate_key(KEY_ED25519, "آخر").key_id
    signer = ctx.key_service.get_signing_key(sign_id)
    other_key = ctx.key_service.get_verification_key(other_id)
    target = tmp_path / "doc.txt"
    target.write_bytes(b"content " * 50)
    result = ctx.sign_service.sign_file(target, signer)

    # مفتاح عام غير معروف (مفتاح آخر)
    report = ctx.sign_service.verify_file(target, result.sig_path, other_key)
    assert report.valid is False
    assert report.status == "key_mismatch"

    # تلاعب بملف التوقيع (تغيير التوقيع فقط)
    doc = json.loads(result.sig_path.read_text(encoding="utf-8"))
    sig_bytes = bytearray(__import__("base64").b64decode(doc["signature"]))
    sig_bytes[0] ^= 0x01
    doc["signature"] = __import__("base64").b64encode(bytes(sig_bytes)).decode("ascii")
    result.sig_path.write_text(json.dumps(doc), encoding="utf-8")
    verify_key = ctx.key_service.get_verification_key(sign_id)
    report2 = ctx.sign_service.verify_file(target, result.sig_path, verify_key)
    assert report2.valid is False
    assert report2.status == "invalid_signature"

    # ملف توقيع تالف الصيغة
    result.sig_path.write_text("{not json", encoding="utf-8")
    report3 = ctx.sign_service.verify_file(target, result.sig_path, verify_key)
    assert report3.valid is False
    assert report3.status == "invalid_sig_file"


# ============================================================================ TC10
def test_tc10_export_import_public_key_fingerprint(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    exchange_id = ctx.key_service.generate_key(KEY_X25519, "مفتاح التبادل").key_id
    ed_id = ctx.key_service.generate_key(KEY_ED25519, "مفتاح التوقيع").key_id
    record = next(r for r in ctx.key_service.list_own_keys() if r.key_id == exchange_id)

    pub_path = tmp_path / "exchange.pub"
    exported = ctx.key_service.export_public_key(exchange_id, pub_path)
    assert exported == pub_path
    document = json.loads(pub_path.read_text(encoding="utf-8"))
    assert document["format"] == "UCS-PUB-1"
    assert document["fingerprint_sha256"] == record.fingerprint
    assert "private" not in json.dumps(document).lower()

    # استيراد في "جهاز آخر" (سياق بيانات منفصل)
    other = AppContext(tmp_path / "other-device")
    imported_preview = other.key_service.import_public_key_file(pub_path)
    assert imported_preview.fingerprint == record.fingerprint
    assert imported_preview.key_id == exchange_id
    assert imported_preview.private_pem is None
    other.key_service.add_public_key(imported_preview)
    stored = other.key_service.list_public_keys()
    assert [r.key_id for r in stored] == [exchange_id]
    assert stored[0].fingerprint == record.fingerprint

    # تشفير ملف بواسطة المفتاح العام المستورد في الجهاز الآخر ثم فك التشفير بالمفتاح الخاص الأصلي
    recipient = other.key_service.get_recipient(exchange_id)
    source = tmp_path / "for-you.txt"
    source.write_bytes(b"message for the key owner")
    encrypted = tmp_path / "for-you.ucs"
    other.file_service.encrypt_file(source, encrypted, recipient=recipient, argon_params=fast_params)
    out_dir = tmp_path / "decrypted"
    out_dir.mkdir()
    dec = ctx.file_service.decrypt_file(
        encrypted, out_dir, private_key=ctx.key_service.get_private_key(exchange_id)
    )
    assert dec.output_path.read_bytes() == source.read_bytes()

    # ملف عام معدّل (بصمة لا تطابق المفتاح) يُرفض
    tampered = tmp_path / "tampered.pub"
    doc = json.loads(pub_path.read_text(encoding="utf-8"))
    doc["fingerprint_sha256"] = "0" * 64
    tampered.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PublicKeyImportError):
        ctx.key_service.import_public_key_file(tampered)

    # إزالة المفتاح العام من المخزن
    other.key_service.remove_public_key(exchange_id)
    assert other.key_service.list_public_keys() == []


def test_key_type_validation(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    ids = _generate_keys(ctx)
    refs = ctx.key_service.list_public_refs((KEY_X25519, KEY_RSA))
    assert {r.key_type for r in refs} == {KEY_X25519, KEY_RSA}
    # مفتاح Ed25519 لا يصلح للتشفير
    with pytest.raises(SecureVaultError):
        ctx.key_service.get_recipient(ids[KEY_ED25519])
    # مفتاح X25519 لا يصلح للتحقق
    with pytest.raises(SecureVaultError):
        ctx.key_service.get_verification_key(ids[KEY_X25519])
    # مفتاح التوقيع يجب أن يكون Ed25519
    with pytest.raises(SecureVaultError):
        ctx.key_service.get_signing_key(ids[KEY_X25519])


# ============================================================================ TC11
def test_tc11_keystore_password_protection(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    password = "Master#Passw0rd!2027"
    with pytest.raises(SecureVaultError):
        ctx.key_service.unlock("anything")  # لا توجد خزنة بعد

    ctx.key_service.create_keystore(password, fast_params)
    ctx.key_service.lock()
    assert not ctx.key_service.is_unlocked
    assert not ctx.keystore.is_unlocked
    with pytest.raises(KeyStoreLockedError):
        ctx.key_service.list_own_keys()
    ctx.key_service.unlock(password)

    # ملف الخزنة مشفر بالكامل ولا يحتوي المفتاح الخاص بصريح النص
    generated = ctx.key_service.generate_key(KEY_ED25519, "سري")
    ctx.key_service.lock()
    raw = ctx.key_service.keystore.path.read_text(encoding="utf-8")
    envelope = json.loads(raw)
    assert envelope["format"] == "UCS-KEYSTORE-1"
    assert envelope["kdf"]["name"] == "argon2id"
    assert envelope["cipher"]["name"] == "aes-256-gcm"
    assert "PRIVATE KEY" not in raw
    ctx.key_service.unlock(password)
    record = ctx.keystore.get_key(generated.key_id)
    assert record.private_pem and "PRIVATE KEY" in record.private_pem

    # كلمة مرور خاطئة تفشل
    ctx.key_service.lock()
    with pytest.raises(WrongPasswordError):
        ctx.key_service.unlock("Wrong#Passw0rd!2027")
    assert not ctx.key_service.is_unlocked

    # تغيير كلمة المرور الرئيسية وإعادة الفتح
    ctx.key_service.unlock(password)
    new_password = "NewMaster#Passw0rd!2027"
    ctx.key_service.change_master_password(password, new_password)
    ctx.key_service.lock()
    with pytest.raises(WrongPasswordError):
        ctx.key_service.unlock(password)
    ctx.key_service.unlock(new_password)
    assert ctx.keystore.get_key(generated.key_id).key_type == KEY_ED25519
    assert len(ctx.key_service.list_own_keys()) == 1


def test_keystore_persists_across_restarts(tmp_path: Path, fast_params) -> None:
    password = "Master#Passw0rd!2027"
    first = AppContext(tmp_path / "persist")
    first.key_service.create_keystore(password, fast_params)
    key_id = first.key_service.generate_key(KEY_X25519, "دائم").key_id

    second = AppContext(tmp_path / "persist")
    assert not second.key_service.is_unlocked
    second.key_service.unlock(password)
    assert [r.key_id for r in second.key_service.list_own_keys()] == [key_id]


def test_export_private_key_is_encrypted_pem(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    key_id = ctx.key_service.generate_key(KEY_ED25519, "للتصدير").key_id
    dest = tmp_path / "private.pem"
    ctx.key_service.export_private_key(key_id, "Export#Passw0rd!", dest)
    text = dest.read_text(encoding="utf-8")
    assert "ENCRYPTED PRIVATE KEY" in text
    assert "BEGIN PRIVATE KEY" not in text.replace("ENCRYPTED PRIVATE KEY", "")
    with pytest.raises(ValidationError):
        ctx.key_service.export_private_key(key_id, "", tmp_path / "x.pem")


# ============================================================================ TC12
def test_tc12_hash_only_verification(ctx: AppContext, tmp_path: Path) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"hello hash world" * 100)
    digest = _sha256(target)

    ok = ctx.sign_service.verify_hash_only(target, digest)
    assert ok.valid is True
    assert ok.status == "hash_match"
    assert ok.actual_sha256 == digest
    # قبول البصمة بأحرف كبيرة أو مع مسافات
    ok2 = ctx.sign_service.verify_hash_only(target, digest.upper())
    assert ok2.valid is True
    grouped = " ".join(digest[i:i + 4] for i in range(0, 64, 4))
    assert ctx.sign_service.verify_hash_only(target, grouped).valid is True

    bad = ctx.sign_service.verify_hash_only(target, "f" * 64)
    assert bad.valid is False
    assert bad.status == "hash_mismatch"
    assert bad.expected_sha256 == "f" * 64

    with pytest.raises(ValidationError):
        ctx.sign_service.verify_hash_only(target, "not-a-hash")
    with pytest.raises(ValidationError):
        ctx.sign_service.verify_hash_only(tmp_path / "missing.bin", digest)


# ============================================================================ إعدادات وإضافات
def test_settings_roundtrip_persists(tmp_path: Path) -> None:
    data = tmp_path / "settings-test"
    data.mkdir()
    store = SettingsStore(data)
    assert store.settings.theme == "light"
    store.update_theme("dark")
    store.settings.argon_iterations = 5
    store.settings.argon_memory_kib = 32 * 1024
    store.settings.argon_parallelism = 2
    store.save()
    reloaded = SettingsStore(data)
    assert reloaded.settings.theme == "dark"
    params = reloaded.settings.argon_params()
    assert (params.memory_kib, params.iterations, params.parallelism) == (32 * 1024, 5, 2)


def test_audit_log_never_contains_secrets(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    unlock_new_keystore(ctx, params=fast_params)
    password = "Very#Secret#Passw0rd!99"
    source = tmp_path / "log-test.txt"
    source.write_bytes(b"data")
    ctx.file_service.encrypt_file(source, tmp_path / "log-test.ucs", password=password, argon_params=fast_params)
    log_file = ctx.data_dir / "audit.log"
    log_text = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
    assert password not in log_text
    assert "PRIVATE KEY" not in log_text


def test_path_traversal_in_folder_archive_rejected(ctx: AppContext, tmp_path: Path, fast_params) -> None:
    """أرشيف ZIP يحتوي مساراً غير آمن (‎../‎) يُرفض عند فك التشفير ولا يُكتب خارجه."""
    from app.core.errors import PathSecurityError

    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("evil/", b"")
        zf.writestr("evil/../../evil.txt", b"evil")
    bad_enc = tmp_path / "bad.ucsf"
    ctx.file_service.encrypt_package(
        bad_zip,
        bad_enc,
        metadata={"kind": "folder", "name": "evil", "size": 4},
        password="Correct#Pass1",
        argon_params=fast_params,
    )
    extract_dir = tmp_path / "extract"
    extract_dir.mkdir()
    with pytest.raises(PathSecurityError):
        ctx.folder_service.decrypt_folder(bad_enc, extract_dir, password="Correct#Pass1")
    assert not (tmp_path / "evil.txt").exists()
    assert not (extract_dir / "evil").exists()
