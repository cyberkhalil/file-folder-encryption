"""خدمة تشفير المجلدات (أرشفة ZIP ثم تشفيرها كملف .ucsf) وفك تشفيرها بأمان."""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from ..core.cipher_engine import ALG_AES_GCM
from ..core.errors import (
    InvalidFormatError,
    OperationCancelled,
    PathSecurityError,
    ValidationError,
)
from ..core.kdf import DEFAULT_ARGON2_PARAMS, Argon2Params
from ..util import safe_filename, unique_path, utc_now_iso
from .common import (
    DecryptResult,
    EncryptResult,
    PrivateKeyRef,
    ProgressCallback,
    PublicKeyRef,
    SubProgress,
)
from .file_service import SUITE_ID_TO_NAME, FileService

_COPY_CHUNK = 1024 * 1024


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelled()


def _scan_folder(folder: Path) -> tuple[int, int, int]:
    """يعيد (عدد الملفات، عدد المجلدات، إجمالي بايتات الملفات) مع تجاهل الروابط الرمزية."""
    files = 0
    dirs = 0
    total = 0
    for root, dirnames, filenames in os.walk(folder, followlinks=False):
        root_path = Path(root)
        dirnames[:] = [d for d in dirnames if not (root_path / d).is_symlink()]
        dirs += len(dirnames)
        for name in filenames:
            path = root_path / name
            if path.is_symlink():
                continue
            files += 1
            try:
                total += path.stat().st_size
            except OSError:
                pass
    return files, dirs, total


class FolderService:
    """تشفير المجلدات كأرشيف واحد (.ucsf) واستعادتها مع الحماية من Path Traversal."""

    def __init__(self, file_service: FileService) -> None:
        self.file_service = file_service

    # ------------------------------------------------------------------ التشفير
    def encrypt_folder(
        self,
        folder: str | Path,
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
        folder = Path(folder)
        if not folder.is_dir():
            raise ValidationError("المجلد المطلوب تشفيره غير موجود.")
        if output is None:
            output = folder.with_name(folder.name + ".ucsf")
        output = Path(output)
        try:
            output.resolve().relative_to(folder.resolve())
            inside = True
        except ValueError:
            inside = False
        if inside:
            raise ValidationError("لا يمكن حفظ الملف المشفر داخل المجلد نفسه؛ اختر مساراً خارجه.")

        file_count, dir_count, total_bytes = _scan_folder(folder)
        comp = SubProgress(progress, 0.0, 30.0)

        with tempfile.TemporaryDirectory(prefix="securevault-") as tmp:
            archive_path = Path(tmp) / "archive.zip"
            self._create_zip_archive(folder, archive_path, total_bytes, comp, cancel_event)
            metadata = {
                "name": folder.name,
                "size": total_bytes,
                "kind": "folder",
                "file_count": file_count,
                "dir_count": dir_count,
                "created_at": utc_now_iso(),
            }
            result = self.file_service.encrypt_package(
                archive_path,
                output,
                metadata=metadata,
                password=password,
                recipient=recipient,
                suite=suite,
                signer=signer,
                argon_params=argon_params,
                progress=progress,
                cancel_event=cancel_event,
                lo=30.0,
                hi=100.0,
            )
            result.original_name = folder.name
            return result

    @staticmethod
    def _create_zip_archive(
        folder: Path,
        archive_path: Path,
        total_bytes: int,
        comp: SubProgress,
        cancel_event: threading.Event | None,
    ) -> None:
        done = 0
        comp(0.0, "جاري ضغط محتويات المجلد...")
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            # إدخال المجلد الجذر (يحافظ على المجلد الفارغ أيضاً)
            zf.writestr(folder.name + "/", b"")
            for root, dirnames, filenames in os.walk(folder, followlinks=False):
                _check_cancel(cancel_event)
                root_path = Path(root)
                dirnames[:] = sorted(d for d in dirnames if not (root_path / d).is_symlink())
                filenames = sorted(filenames)
                rel_dir = root_path.relative_to(folder).as_posix()
                for d in dirnames:
                    arc = f"{folder.name}/{rel_dir}/{d}/" if rel_dir != "." else f"{folder.name}/{d}/"
                    dir_info = zipfile.ZipInfo(arc)
                    dir_info.external_attr = 0o40755 << 16 | 0x10
                    zf.writestr(dir_info, b"")
                for filename in filenames:
                    file_path = root_path / filename
                    if file_path.is_symlink() or not file_path.is_file():
                        continue
                    arc = f"{folder.name}/{rel_dir}/{filename}" if rel_dir != "." else f"{folder.name}/{filename}"
                    zf.write(file_path, arc)
                    try:
                        done += file_path.stat().st_size
                    except OSError:
                        pass
                    frac = done / total_bytes if total_bytes > 0 else 1.0
                    comp(min(frac, 1.0), "جاري ضغط محتويات المجلد...")
        comp(1.0, "تم تجهيز أرشيف المجلد.")

    # ------------------------------------------------------------------ فك التشفير
    def decrypt_folder(
        self,
        source: str | Path,
        dest_dir: str | Path,
        *,
        password: str | None = None,
        private_key: PrivateKeyRef | None = None,
        verify_key: PublicKeyRef | None = None,
        progress: ProgressCallback = None,
        cancel_event: threading.Event | None = None,
    ) -> DecryptResult:
        began = time.perf_counter()
        info = self.file_service.read_info(source)
        if info.header.kind != "folder":
            raise ValidationError("الملف المحدد ليس حزمة مجلد مشفرة (.ucsf).")
        dest_base = Path(dest_dir)
        dest_base.mkdir(parents=True, exist_ok=True)
        folder_name = safe_filename(info.header.original_name, fallback="decrypted_folder")

        with tempfile.TemporaryDirectory(prefix="securevault-") as tmp:
            archive_path = Path(tmp) / "archive.zip"
            raw = self.file_service.decrypt_to_path(
                source,
                archive_path,
                password=password,
                private_key=private_key,
                verify_key=verify_key,
                progress=progress,
                cancel_event=cancel_event,
                lo=0.0,
                hi=75.0,
            )
            _check_cancel(cancel_event)
            target_root = unique_path(dest_base / folder_name)
            created = not target_root.exists()
            try:
                extracted_bytes = self._extract_zip_safely(
                    archive_path, target_root, folder_name, progress, cancel_event
                )
            except BaseException:
                if created and target_root.exists():
                    shutil.rmtree(target_root, ignore_errors=True)
                raise

        return DecryptResult(
            output_path=target_root,
            original_name=info.header.original_name or folder_name,
            size=extracted_bytes,
            sha256=raw.sha256,
            signed=info.header.is_signed,
            signature_status=raw.signature_status,
            suite=SUITE_ID_TO_NAME.get(info.header.suite_id, info.header.suite_name),
            wrap_alg=info.header.wrap_alg,
            elapsed=time.perf_counter() - began,
            extracted_path=target_root,
        )

    @staticmethod
    def _sanitize_entry_parts(name: str) -> list[str]:
        """يتحقق من اسم عنصر داخل ZIP ويمنع المسارات المطلقة و ‎..‎ وأحرف محرك الأقراص."""
        if "\x00" in name:
            raise PathSecurityError()
        if "\\" in name:
            raise PathSecurityError()
        if name.startswith("/"):
            raise PathSecurityError()
        if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
            raise PathSecurityError()
        pure = PurePosixPath(name)
        if pure.is_absolute():
            raise PathSecurityError()
        parts = [p for p in pure.parts if p not in ("", ".")]
        if any(p == ".." for p in parts):
            raise PathSecurityError()
        return parts

    def _extract_zip_safely(
        self,
        archive_path: Path,
        target_root: Path,
        folder_name: str,
        progress: ProgressCallback,
        cancel_event: threading.Event | None,
    ) -> int:
        sub = SubProgress(progress, 75.0, 100.0)
        total_uncompressed = 0
        entries: list[tuple[zipfile.ZipInfo, list[str]]] = []

        try:
            zf = zipfile.ZipFile(archive_path, "r")
        except (zipfile.BadZipFile, OSError) as exc:
            raise InvalidFormatError("أرشيف المجلد تالف أو غير صالح.") from exc

        with zf:
            infos = zf.infolist()
            if not infos:
                raise InvalidFormatError("أرشيف المجلد فارغ أو تالف.")
            for info in infos:
                parts = self._sanitize_entry_parts(info.filename)
                # منع الروابط الرمزية وأنواع الملفات الخاصة اعتماداً على سمات Unix
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise PathSecurityError("الأرشيف يحتوي على رابط رمزي (Symlink) وتم رفضه.")
                if not parts:
                    continue
                # إزالة اسم المجلد الجذر إن وُجد حتى يُستخرج داخل target_root
                if parts[0] == folder_name:
                    parts = parts[1:]
                    if not parts:
                        continue
                entries.append((info, parts))
                if not info.is_dir():
                    total_uncompressed += info.file_size
            if not entries:
                raise InvalidFormatError("أرشيف المجلد لا يحتوي على عناصر صالحة.")

            target_root.mkdir(parents=True, exist_ok=True)
            root_resolved = target_root.resolve()
            done = 0
            sub(0.0, "جاري استخراج ملفات المجلد...")
            for info, parts in entries:
                _check_cancel(cancel_event)
                destination = target_root.joinpath(*parts)
                resolved = destination.resolve()
                if resolved != root_resolved and root_resolved not in resolved.parents:
                    raise PathSecurityError()
                if info.is_dir() or info.filename.endswith("/"):
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, destination.open("wb") as dst:
                    while True:
                        _check_cancel(cancel_event)
                        chunk = src.read(_COPY_CHUNK)
                        if not chunk:
                            break
                        dst.write(chunk)
                        done += len(chunk)
                        frac = done / total_uncompressed if total_uncompressed else 1.0
                        sub(min(frac, 1.0), "جاري استخراج ملفات المجلد...")
                try:
                    mtime = time.mktime(info.date_time + (0, 0, -1))
                    os.utime(destination, (mtime, mtime))
                except (OSError, OverflowError, ValueError):
                    pass
        sub(1.0, "تم استخراج المجلد بنجاح.")
        return total_uncompressed
