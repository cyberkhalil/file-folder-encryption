"""النافذة الرئيسية للتطبيق: الشريط الجانبي، الصفحات، سجل العمليات، وشريط الحالة مع التقدم والإلغاء."""
from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __version__
from ..context import AppContext
from ..services.task_runner import TaskRunner
from .helpers import repolish
from .icons import NAV_ICON_ACTIVE, NAV_ICON_IDLE, make_app_icon, make_icon, make_logo_pixmap
from .pages.decrypt_page import DecryptPage
from .pages.encrypt_page import EncryptPage
from .pages.folders_page import FoldersPage
from .pages.keys_page import KeysPage
from .pages.settings_page import SettingsPage
from .pages.sign_page import SignPage
from .theme import load_stylesheet
from .widgets.log_panel import LogPanel

# (نص الزر، تلميح شريط الحالة، نوع الأيقونة)
_NAV_ENTRIES = [
    ("تشفير الملفات", "تشفير ملف واحد إلى صيغة .ucs", "encrypt"),
    ("فك تشفير الملفات", "استعادة الملفات المشفرة .ucs", "decrypt"),
    ("تشفير المجلدات", "أرشفة وتشفير المجلدات .ucsf", "folder"),
    ("إدارة المفاتيح", "توليد المفاتيح وتصديرها واستيرادها", "key"),
    ("التوقيع والتحقق", "توقيع Ed25519 والتحقق من البصمات", "sign"),
    ("الإعدادات", "المظهر ومعاملات Argon2id", "settings"),
]

_STATUS_DOT = {
    "ok": "#22c55e",
    "locked": "#f59e0b",
    "none": "#94a3b8",
}


class MainWindow(QMainWindow):
    """نافذة SecureVault الرئيسية بواجهة عربية من اليمين إلى اليسار."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.runner = TaskRunner(self)
        self._restore_cb: Callable[[], None] | None = None
        self._busy_title = ""
        self.setWindowTitle(f"{__app_name__} — نظام تشفير الملفات والمجلدات")
        self.setWindowIcon(make_app_icon())
        self.resize(1240, 860)
        self.setMinimumSize(1000, 680)

        root = QWidget()
        root.setObjectName("Root")
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)
        self.setCentralWidget(root)

        # ------------------------------------------------------------ الشريط الجانبي
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(256)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(14, 18, 14, 14)
        side_layout.setSpacing(6)

        brand = QHBoxLayout()
        brand.setContentsMargins(2, 0, 2, 0)
        brand.setSpacing(10)
        logo = QLabel()
        logo.setObjectName("AppLogo")
        logo.setPixmap(make_logo_pixmap(42))
        logo.setFixedSize(42, 42)
        brand_text = QVBoxLayout()
        brand_text.setContentsMargins(0, 0, 0, 0)
        brand_text.setSpacing(0)
        app_title = QLabel(__app_name__)
        app_title.setObjectName("AppTitle")
        app_subtitle = QLabel("تشفير الملفات والمجلدات")
        app_subtitle.setObjectName("AppSubtitle")
        brand_text.addWidget(app_title)
        brand_text.addWidget(app_subtitle)
        brand.addWidget(logo, 0, Qt.AlignmentFlag.AlignVCenter)
        brand.addLayout(brand_text, 1)
        side_layout.addLayout(brand)
        side_layout.addSpacing(14)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons: list[QPushButton] = []
        self._nav_insert_at = side_layout.count()

        self.keystore_status = QLabel()
        self.keystore_status.setObjectName("KeyStoreStatus")
        self.keystore_status.setTextFormat(Qt.TextFormat.RichText)
        self.keystore_status.setWordWrap(True)
        self.keystore_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side_layout.addWidget(self.keystore_status)

        self.theme_btn = QPushButton()
        self.theme_btn.setObjectName("ThemeToggle")
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.setToolTip("تبديل مظهر التطبيق بين الفاتح والداكن")
        self.theme_btn.clicked.connect(self._toggle_theme)
        side_layout.addWidget(self.theme_btn)

        version = QLabel(f"الإصدار {__version__}")
        version.setObjectName("AppVersion")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side_layout.addWidget(version)
        root_layout.addWidget(sidebar)

        # ------------------------------------------------------------ منطقة المحتوى
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(16, 12, 16, 10)
        content_layout.setSpacing(8)

        self.stack = QStackedWidget()
        self.pages = [
            EncryptPage(self),
            DecryptPage(self),
            FoldersPage(self),
            KeysPage(self),
            SignPage(self),
            SettingsPage(self),
        ]
        for page in self.pages:
            self.stack.addWidget(page)
        content_layout.addWidget(self.stack, 1)

        self.log_panel = LogPanel()
        content_layout.addWidget(self.log_panel)
        root_layout.addWidget(content, 1)

        # ------------------------------------------------------------ الشريط الجانبي — الأزرار
        for index, (label, tip, kind) in enumerate(_NAV_ENTRIES):
            button = QPushButton(label)
            button.setProperty("nav", True)
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setToolTip(tip)
            button.setIcon(make_icon(kind, NAV_ICON_IDLE))
            button.setIconSize(QSize(20, 20))
            button.clicked.connect(lambda _checked=False, i=index: self.go_to(i))
            self.nav_group.addButton(button, index)
            side_layout.insertWidget(self._nav_insert_at + index, button)
            self.nav_buttons.append(button)
        side_layout.insertStretch(self._nav_insert_at + len(self.nav_buttons), 1)

        # ------------------------------------------------------------ شريط الحالة
        status = QStatusBar()
        status.setSizeGripEnabled(False)
        self.setStatusBar(status)
        self.status_label = QLabel("جاهز")
        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("TaskProgress")
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFormat("%p%")
        self.progress_bar.setFixedWidth(240)
        self.progress_bar.setVisible(False)
        self.cancel_btn = QPushButton("إلغاء العملية")
        self.cancel_btn.setProperty("danger", True)
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self.cancel_task)
        status.addWidget(self.status_label, 1)
        status.addPermanentWidget(self.progress_bar)
        status.addPermanentWidget(self.cancel_btn)

        self.go_to(0)
        self.ctx.settings_store.reload()
        self.apply_theme(self.ctx.settings_store.settings.theme)
        self._update_keystore_status()

    # ================================================================== التنقل والمظهر
    def go_to(self, index: int) -> None:
        if not (0 <= index < len(self.pages)):
            return
        self.stack.setCurrentIndex(index)
        self.nav_buttons[index].setChecked(True)
        for i, button in enumerate(self.nav_buttons):
            kind = _NAV_ENTRIES[i][2]
            button.setIcon(make_icon(kind, NAV_ICON_ACTIVE if i == index else NAV_ICON_IDLE))
        self.status_message(self.nav_buttons[index].toolTip())

    def apply_theme(self, theme: str) -> None:
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(load_stylesheet(theme))
        self._update_theme_button(theme)
        repolish(self)
        self.log_panel.text.update()

    def _update_theme_button(self, theme: str) -> None:
        if theme == "dark":
            self.theme_btn.setText("التبديل إلى الوضع الفاتح")
            self.theme_btn.setIcon(make_icon("sun", "#c9d6ec"))
        else:
            self.theme_btn.setText("التبديل إلى الوضع الداكن")
            self.theme_btn.setIcon(make_icon("moon", "#c9d6ec"))
        self.theme_btn.setIconSize(QSize(16, 16))

    def _toggle_theme(self) -> None:
        current = self.ctx.settings_store.settings.theme
        theme = "light" if current == "dark" else "dark"
        self.ctx.settings_store.update_theme(theme)
        self.apply_theme(theme)
        # تحديث أزرار المظهر في صفحة الإعدادات دون إعادة إطلاق الإشارات
        settings_page = self.pages[5]
        refresh = getattr(settings_page, "refresh", None)
        if callable(refresh):
            refresh()
        self.notify(f"تم تبديل المظهر إلى الوضع {'الداكن' if theme == 'dark' else 'الفاتح'}.", "info")

    def _update_keystore_status(self) -> None:
        key_service = self.ctx.key_service
        if not key_service.keystore_exists:
            state, title, detail = "none", "غير منشأة", "أنشئها من «إدارة المفاتيح»"
        elif key_service.is_unlocked:
            try:
                count = len(key_service.list_own_keys())
            except Exception:  # noqa: BLE001
                count = 0
            state, title, detail = "ok", "مفتوحة", f"{count} مفتاح في الذاكرة"
        else:
            state, title, detail = "locked", "مقفلة", "أدخل كلمة المرور الرئيسية"
        dot = _STATUS_DOT[state]
        self.keystore_status.setProperty("state", state)
        self.keystore_status.setText(
            f'<span style="color:{dot}; font-size:12pt;">●</span> '
            f'<b>خزنة المفاتيح: {title}</b><br>'
            f'<span style="font-size:8pt;">{detail}</span>'
        )
        repolish(self.keystore_status)

    def refresh_pages(self) -> None:
        for page in self.pages:
            try:
                page.refresh()
            except Exception as exc:  # noqa: BLE001 - لا نسمح لخطأ صفحة بتعطيل الواجهة
                self.notify(f"تعذّر تحديث إحدى الصفحات: {exc}", "error")

    def on_keystore_changed(self) -> None:
        """يُستدعى بعد إنشاء الخزنة أو فتحها أو قفلها."""
        self._update_keystore_status()
        self.refresh_pages()

    def on_keys_changed(self) -> None:
        """يُستدعى بعد توليد/حذف/استيراد/إزالة المفاتيح."""
        self._update_keystore_status()
        self.refresh_pages()

    # ================================================================== السجل وشريط الحالة
    def notify(self, message: str, kind: str = "info") -> None:
        self.log_panel.add(message, kind)
        self.status_message(message)

    def status_message(self, text: str) -> None:
        self.status_label.setText(text or "جاهز")

    # ================================================================== المهام الخلفية
    def run_task(
        self,
        job: Callable[..., Any],
        *,
        title: str,
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[str], None] | None = None,
        on_cancelled: Callable[[], None] | None = None,
        restore: Callable[[], None] | None = None,
    ) -> None:
        """يشغّل عملية طويلة في خيط خلفي مع شريط تقدم وإلغاء وتحديث الواجهة عند الانتهاء."""
        if self.runner.is_busy:
            self.notify("هناك عملية جارية بالفعل. انتظر اكتمالها أو ألغِها أولاً.", "warn")
            if restore is not None:
                restore()
            return
        self._restore_cb = restore
        self._busy_title = title
        self.notify(f"بدء العملية: {title}...", "info")
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("%p%")
        self.progress_bar.setVisible(True)
        self.cancel_btn.setEnabled(True)
        self.cancel_btn.setVisible(True)

        def finish_ui() -> None:
            self.progress_bar.setVisible(False)
            self.cancel_btn.setVisible(False)
            cb = self._restore_cb
            self._restore_cb = None
            if cb is not None:
                try:
                    cb()
                except Exception:  # noqa: BLE001
                    pass

        def handle_success(result: Any) -> None:
            finish_ui()
            if on_success is not None:
                on_success(result)

        def handle_error(message: str) -> None:
            finish_ui()
            if on_error is not None:
                on_error(message)

        def handle_cancelled() -> None:
            finish_ui()
            if on_cancelled is not None:
                on_cancelled()

        accepted = self.runner.submit(
            job,
            on_progress=self._on_task_progress,
            on_success=handle_success,
            on_error=handle_error,
            on_cancelled=handle_cancelled,
        )
        if accepted is None:
            finish_ui()
            self.notify("تعذّر بدء العملية: النظام مشغول.", "warn")

    def _on_task_progress(self, percent: float, message: str) -> None:
        value = max(0, min(100, int(round(percent))))
        self.progress_bar.setValue(value)
        self.progress_bar.setFormat("%p%")
        if message:
            self.status_label.setText(f"{self._busy_title}: {message}")

    def cancel_task(self) -> None:
        if self.runner.is_busy:
            self.runner.cancel()
            self.cancel_btn.setEnabled(False)
            self.status_label.setText(f"{self._busy_title}: جارٍ إلغاء العملية...")

    # ================================================================== الإغلاق
    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt API
        if self.runner.is_busy:
            answer = QMessageBox.question(
                self,
                "عملية جارية",
                "هناك عملية جارية حالياً. هل تريد إلغاءها وإغلاق التطبيق؟",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.runner.cancel()
            self.runner.wait_for_done(5000)
        # قفل الخزنة وإزالة المفاتيح من الذاكرة عند الإغلاق
        try:
            self.ctx.key_service.lock()
        except Exception:  # noqa: BLE001
            pass
        event.accept()
