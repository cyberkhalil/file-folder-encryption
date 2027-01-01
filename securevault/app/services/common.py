"""أنواع مشتركة بين طبقة الخدمات (مراجع المفاتيح، التقدم، النتائج)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

ProgressCallback = Optional[Callable[[float, str], None]]


class SubProgress:
    """يحوّل تقدماً نسبياً (0..1) إلى نسبة ضمن نطاق فرعي من شريط التقدم الكلي."""

    def __init__(self, callback: ProgressCallback, lo: float, hi: float) -> None:
        self.callback = callback
        self.lo = lo
        self.hi = hi

    def __call__(self, fraction: float, message: str) -> None:
        if self.callback is None:
            return
        fraction = 0.0 if fraction < 0 else 1.0 if fraction > 1 else fraction
        self.callback(self.lo + (self.hi - self.lo) * fraction, message)


@dataclass(frozen=True)
class PublicKeyRef:
    """مرجع مفتاح عام (من خزنة المستخدم أو مخزن المفاتيح المستوردة)."""

    key_id: str
    key_type: str  # X25519 | ED25519 | RSA
    pem: str
    fingerprint: str = ""
    label: str = ""

    @property
    def display_name(self) -> str:
        name = self.label or self.key_id
        return f"{name} — {self.key_type}"


@dataclass(frozen=True)
class PrivateKeyRef:
    """مرجع مفتاح خاص غير مشفّر في الذاكرة (يُستخدم لحظياً داخل عملية واحدة فقط)."""

    key_id: str
    key_type: str
    pem: str
    public_pem: str = ""
    fingerprint: str = ""


@dataclass
class EncryptResult:
    output_path: Path
    original_name: str
    output_size: int
    suite: str
    wrap_alg: int
    signed: bool
    elapsed: float = 0.0


@dataclass
class DecryptResult:
    output_path: Path
    original_name: str
    size: int
    sha256: str
    signed: bool
    signature_status: str  # none | verified | unverified
    suite: str = ""
    wrap_alg: int = 0
    elapsed: float = 0.0
    extracted_path: Path | None = None


@dataclass
class SignResult:
    sig_path: Path
    key_id: str
    file_sha256: str
    elapsed: float = 0.0


@dataclass
class VerificationReport:
    status: str  # valid | file_modified | invalid_signature | key_mismatch | invalid_sig_file | hash_match | hash_mismatch
    valid: bool
    title: str
    message: str
    file_path: str = ""
    actual_sha256: str = ""
    expected_sha256: str = ""
    key_id: str = ""
    fingerprint: str = ""
    signed_at: str = ""
    details: list[str] = field(default_factory=list)
