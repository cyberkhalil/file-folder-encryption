"""تهيئة الاختبارات: مسارات بيانات معزولة وبيئة Qt بلا شاشة."""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

# يجب ضبط منصة Qt قبل أي استيراد لـ PySide6
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.context import AppContext  # noqa: E402
from app.core.kdf import Argon2Params  # noqa: E402
from app.services.common import PrivateKeyRef, PublicKeyRef  # noqa: E402


@pytest.fixture()
def fast_params() -> Argon2Params:
    """معاملات Argon2id سريعة للاختبارات (8 ميجابايت، تكرار واحد، مسار واحد)."""
    return Argon2Params(memory_kib=8 * 1024, iterations=1, parallelism=1)


@pytest.fixture()
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "appdata"
    target.mkdir()
    monkeypatch.setenv("SECUREVAULT_HOME", str(target))
    monkeypatch.setenv("APPDATA", str(target))
    return target


@pytest.fixture()
def ctx(data_dir: Path) -> AppContext:
    return AppContext(data_dir)


def unlock_new_keystore(ctx: AppContext, password: str = "Master#Passw0rd!2027", params: Argon2Params | None = None) -> None:
    """ينشئ خزنة مفاتيح جديدة (إن لم توجد) ويفتحها."""
    from app.core.kdf import DEFAULT_ARGON2_PARAMS

    if not ctx.key_service.keystore_exists:
        ctx.key_service.create_keystore(password, params or DEFAULT_ARGON2_PARAMS)
    ctx.key_service.unlock(password)


def own_public_ref(ctx: AppContext, key_id: str) -> PublicKeyRef:
    return ctx.key_service.get_public_ref(key_id)


def own_private_ref(ctx: AppContext, key_id: str) -> PrivateKeyRef:
    return ctx.key_service.get_private_key(key_id)


@pytest.fixture(scope="session")
def qapp():
    from app.main import create_application

    app = create_application(["pytest"])
    yield app
