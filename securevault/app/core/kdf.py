"""اشتقاق المفاتيح من كلمات المرور باستخدام Argon2id (RFC 9106)."""
from __future__ import annotations

import secrets
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw

from .errors import ValidationError

SALT_SIZE = 16
DEFAULT_HASH_LEN = 32
# الحدود الدنيا الموصى بها من RFC 9106 والحدود التي نسمح بها في الإعدادات
MIN_MEMORY_KIB = 8 * 1024
MAX_MEMORY_KIB = 1024 * 1024
MIN_ITERATIONS = 1
MAX_ITERATIONS = 20
MIN_PARALLELISM = 1
MAX_PARALLELISM = 16


@dataclass(frozen=True)
class Argon2Params:
    """معاملات Argon2id المخزنة في ترويسة الملف أو ملف المفاتيح."""

    memory_kib: int = 65536  # 64 MiB
    iterations: int = 3
    parallelism: int = 4

    def validate(self) -> None:
        if not (MIN_MEMORY_KIB <= self.memory_kib <= MAX_MEMORY_KIB):
            raise ValidationError(
                f"ذاكرة Argon2id يجب أن تكون بين {MIN_MEMORY_KIB // 1024} و{MAX_MEMORY_KIB // 1024} ميجابايت."
            )
        if not (MIN_ITERATIONS <= self.iterations <= MAX_ITERATIONS):
            raise ValidationError(f"عدد تكرارات Argon2id يجب أن يكون بين {MIN_ITERATIONS} و{MAX_ITERATIONS}.")
        if not (MIN_PARALLELISM <= self.parallelism <= MAX_PARALLELISM):
            raise ValidationError(f"التوازي في Argon2id يجب أن يكون بين {MIN_PARALLELISM} و{MAX_PARALLELISM}.")

    def to_dict(self) -> dict:
        return {
            "memory_kib": self.memory_kib,
            "iterations": self.iterations,
            "parallelism": self.parallelism,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Argon2Params":
        try:
            params = cls(
                memory_kib=int(data["memory_kib"]),
                iterations=int(data["iterations"]),
                parallelism=int(data["parallelism"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError("معاملات Argon2id المخزنة غير صالحة.") from exc
        params.validate()
        return params


DEFAULT_ARGON2_PARAMS = Argon2Params()


def generate_salt() -> bytes:
    return secrets.token_bytes(SALT_SIZE)


def derive_key(
    password: str | bytes,
    salt: bytes,
    params: Argon2Params = DEFAULT_ARGON2_PARAMS,
    length: int = DEFAULT_HASH_LEN,
) -> bytes:
    """يشتق مفتاحاً من كلمة مرور باستخدام Argon2id مع ملح عشوائي."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not password:
        raise ValidationError("كلمة المرور لا يمكن أن تكون فارغة.")
    if len(salt) < 8:
        raise ValidationError("طول ملح Argon2id قصير جداً.")
    params.validate()
    if length < 16 or length > 64:
        raise ValidationError("طول المفتاح المشتق غير صالح.")
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=params.iterations,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=length,
        type=Type.ID,
        version=19,
    )
