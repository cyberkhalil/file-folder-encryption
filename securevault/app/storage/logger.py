"""سجل تدقيق/تشغيل غير حساس (لا تُكتب فيه المفاتيح أو كلمات المرور أبداً)."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGGER_NAME = "securevault"
LOG_FORMAT = "%(asctime)s | %(levelname)s | %(message)s"


def setup_logger(data_dir: Path, *, level: int = logging.INFO) -> logging.Logger:
    """يهيئ سجل ملف دوّار في مجلد البيانات ويعيد الـ logger."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    target = (Path(data_dir) / "audit.log").resolve()

    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler) and Path(handler.baseFilename).resolve() == target:
            return logger  # مهيأ مسبقاً

    handler = RotatingFileHandler(target, maxBytes=1024 * 1024, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    logger.addHandler(handler)
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger if not name else logger.getChild(name)
