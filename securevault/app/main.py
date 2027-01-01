"""نقطة تشغيل تطبيق SecureVault (واجهة PySide6 عربية RTL)."""
from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox

from . import __app_name__, __version__
from .context import AppContext
from .ui.icons import make_app_icon
from .ui.main_window import MainWindow


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securevault",
        description=f"{__app_name__} — نظام تشفير الملفات والمجلدات وتبادل المفاتيح والتوقيع الرقمي.",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="مجلد بيانات التطبيق (خزنة المفاتيح، الإعدادات، السجلات). افتراضياً مجلد بيانات المستخدم.",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    return parser


def create_application(argv: list[str] | None = None) -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName(__app_name__)
    app.setApplicationDisplayName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setOrganizationName("SecureVault")
    app.setWindowIcon(make_app_icon())
    app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    try:
        app.setStyle("Fusion")
    except Exception:  # noqa: BLE001
        pass
    return app


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    app = create_application()
    try:
        ctx = AppContext(data_dir=Path(args.data_dir) if args.data_dir else None)
        window = MainWindow(ctx)
        window.show()
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        QMessageBox.critical(
            None,
            "خطأ في بدء التشغيل",
            f"تعذّر بدء تشغيل {__app_name__}:\n{exc}",
        )
        return 1
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
