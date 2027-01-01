"""اختبارات الواجهة (تعمل بلا شاشة عبر QT_QPA_PLATFORM=offscreen)."""
from __future__ import annotations

import time
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from app.context import AppContext
from app.ui.main_window import MainWindow
from app.ui.theme import load_stylesheet
from app.ui.widgets.password_field import PasswordField, password_strength


def _pump(app: QApplication, condition, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        app.processEvents()
        if condition():
            return
        time.sleep(0.01)
    app.processEvents()
    raise AssertionError("انتهت مهلة انتظار الواجهة")


@pytest.fixture()
def window(qapp, data_dir: Path, fast_params):
    ctx = AppContext(data_dir)
    # معاملات سريعة حتى لا تستغرق اختبارات الواجهة وقتاً طويلاً
    ctx.settings_store.settings.set_argon_params(fast_params)
    ctx.settings_store.save()
    win = MainWindow(ctx)
    win.show()
    qapp.processEvents()
    yield win
    win.close()
    qapp.processEvents()


def test_window_structure_and_navigation(window: MainWindow, qapp: QApplication) -> None:
    assert len(window.pages) == 6
    labels = [b.text() for b in window.nav_buttons]
    assert labels == ["تشفير الملفات", "فك تشفير الملفات", "تشفير المجلدات", "إدارة المفاتيح", "التوقيع والتحقق", "الإعدادات"]
    assert qapp.layoutDirection() == Qt.LayoutDirection.RightToLeft
    for index in range(6):
        window.go_to(index)
        qapp.processEvents()
        assert window.stack.currentIndex() == index
        assert window.nav_buttons[index].isChecked()
    assert "غير منشأة" in window.keystore_status.text()


def test_themes_load_and_switch(window: MainWindow, qapp: QApplication) -> None:
    light = load_stylesheet("light")
    dark = load_stylesheet("dark")
    assert light and dark and light != dark
    assert "QFrame#Sidebar" in light and "QFrame#Sidebar" in dark
    settings_page = window.pages[5]
    window.go_to(5)
    settings_page.theme_dark.setChecked(True)
    qapp.processEvents()
    assert window.ctx.settings_store.settings.theme == "dark"
    assert qapp.styleSheet() == dark
    settings_page.theme_light.setChecked(True)
    qapp.processEvents()
    assert window.ctx.settings_store.settings.theme == "light"
    assert qapp.styleSheet() == light


def test_stylesheet_assets_and_icons_resolved(qapp: QApplication) -> None:
    from PySide6.QtCore import QSize

    from app.ui.icons import make_app_icon, make_icon, make_logo_pixmap
    from app.ui.theme import THEME_DIR

    for theme in ("light", "dark"):
        sheet = load_stylesheet(theme)
        assert "@THEME_DIR@" not in sheet
        assert THEME_DIR.as_posix() in sheet
    for asset in (
        "check-light.svg", "check-dark.svg",
        "chevron-down-light.svg", "chevron-down-dark.svg",
        "chevron-up-light.svg", "chevron-up-dark.svg",
        "radio-on-light.svg", "radio-on-dark.svg",
        "radio-off-light.svg", "radio-off-dark.svg",
    ):
        assert (THEME_DIR / asset).is_file(), asset
    for kind in ("encrypt", "decrypt", "folder", "key", "sign", "settings", "moon", "sun"):
        assert not make_icon(kind).pixmap(QSize(20, 20)).isNull(), kind
    # الشعار الرسمي للتطبيق (درع SecureVault) موجود ومُحمَّل ويُستخدم في الشريط الجانبي وأيقونة النافذة
    from app.ui import icons

    assets_dir = Path(icons.__file__).resolve().parent / "assets"
    assert (assets_dir / "logo_emblem.png").is_file()
    assert (assets_dir / "logo.png").is_file()
    assert icons._emblem() is not None and not icons._emblem().isNull()
    logo = make_logo_pixmap(42)
    assert not logo.isNull()
    center = logo.toImage().pixelColor(logo.width() // 2, logo.height() // 2)
    assert center.alpha() == 255  # البطاقة البيضاء غير شفافة
    corner = logo.toImage().pixelColor(0, 0)
    assert corner.alpha() == 0  # الزوايا الدائرية شفافة
    assert not make_app_icon().isNull()


def test_log_panel_is_collapsible_by_default(window: MainWindow, qapp: QApplication) -> None:
    panel = window.log_panel
    assert not panel.is_expanded()
    assert panel.text.isHidden()
    assert panel.clear_button.isEnabled() is False

    window.notify("رسالة تجريبية", "info")
    qapp.processEvents()
    assert panel.count_label.text() == "1"
    assert not panel.count_label.isHidden()
    assert panel.clear_button.isEnabled() is True
    assert panel.toggle_button.text() == "عرض السجل"

    panel.toggle_button.click()
    qapp.processEvents()
    assert panel.is_expanded() and not panel.text.isHidden()
    assert panel.toggle_button.text() == "إخفاء السجل"
    assert panel.text.maximumHeight() <= 100

    panel.clear_button.click()
    qapp.processEvents()
    assert panel.text.toPlainText() == ""
    assert panel.count_label.isHidden()
    assert panel.clear_button.isEnabled() is False

    panel.set_expanded(False)
    assert panel.text.isHidden()


def test_sidebar_theme_toggle_switches_and_persists(window: MainWindow, qapp: QApplication) -> None:
    assert window.theme_btn.text()
    # زر تبديل المظهر ليس جزءاً من أزرار التنقل الستة
    assert window.theme_btn not in window.nav_buttons
    initial = window.ctx.settings_store.settings.theme
    window.theme_btn.click()
    qapp.processEvents()
    expected = "light" if initial == "dark" else "dark"
    assert window.ctx.settings_store.settings.theme == expected
    assert qapp.styleSheet() == load_stylesheet(expected)
    assert window.pages[5].theme_dark.isChecked() == (expected == "dark")
    assert window.pages[5].theme_light.isChecked() == (expected == "light")
    window.theme_btn.click()
    qapp.processEvents()
    assert window.ctx.settings_store.settings.theme == initial


def test_password_strength_meter(qapp: QApplication) -> None:
    assert password_strength("")[0] == 0
    weak_score, weak_cat = password_strength("abc")
    assert weak_cat == "weak" and weak_score < 40
    strong_score, strong_cat = password_strength("Str0ng#Passw0rd!2027")
    assert strong_cat == "strong" and strong_score >= 85
    field = PasswordField("اختبار")
    field.setText("abc")
    assert field.meter is not None and field.strength_label is not None
    assert "ضعيفة" in field.strength_label.text()
    field.setText("Str0ng#Passw0rd!2027")
    assert "قوية" in field.strength_label.text()
    field.toggle_button.setChecked(True)
    assert field.edit.echoMode().name == "Normal"
    field.toggle_button.setChecked(False)
    assert field.edit.echoMode().name == "Password"


def test_drop_zone_emits_path(qapp: QApplication, tmp_path: Path) -> None:
    from app.ui.widgets.drop_zone import DropZone

    zone = DropZone("file")
    seen: list[str] = []
    zone.pathChanged.connect(seen.append)
    file = tmp_path / "a.txt"
    file.write_text("x", encoding="utf-8")
    zone.set_path(str(file))
    assert zone.path() == str(file)
    assert seen == [str(file)]
    zone.clear()
    assert zone.path() == "" and seen[-1] == ""


def test_keys_page_create_keystore_and_generate_key(window: MainWindow, qapp: QApplication) -> None:
    page = window.pages[3]
    window.go_to(3)
    assert page.create_box.isVisible() or not page.create_box.isHidden()
    page.create_password.setText("Master#Passw0rd!2027")
    page.create_confirm.setText("Master#Passw0rd!2027")
    page.create_btn.click()
    _pump(qapp, lambda: not window.runner.is_busy and window.ctx.key_service.is_unlocked and page.create_box.isHidden())
    assert "مفتوحة" in window.keystore_status.text()
    assert page.unlocked_box.isVisible() or not page.unlocked_box.isHidden()

    # توليد مفتاح Ed25519
    idx = page.key_type_combo.findData("ED25519")
    page.key_type_combo.setCurrentIndex(idx)
    page.key_label_edit.setText("مفتاح التوقيع")
    page.generate_btn.click()
    _pump(qapp, lambda: not window.runner.is_busy and page.own_table.rowCount() == 1)
    assert page.own_table.item(0, 0).text() == "مفتاح التوقيع"
    assert len(window.ctx.key_service.list_own_keys()) == 1
    # تنسيق الجدول: تاريخ مختصر، بصمة مختصرة مع البصمة الكاملة في التلميح، ونوع مختصر
    created_cell = page.own_table.item(0, 3).text()
    assert "20" in created_cell and ":" in created_cell and "T" not in created_cell
    assert page.own_table.item(0, 1).text().startswith("Ed25519")
    record = window.ctx.key_service.list_own_keys()[0]
    fingerprint_tip = page.own_table.item(0, 4).toolTip()
    assert "…" in page.own_table.item(0, 4).text() or "..." in page.own_table.item(0, 4).text()
    assert record.fingerprint.upper()[:4] in fingerprint_tip
    assert record.fingerprint.upper()[-4:] in fingerprint_tip
    assert record.fingerprint.upper()[:10] in page.own_table.item(0, 4).text().replace("\u2066", "").replace("\u2069", "")
    assert page.own_empty_label.isHidden()
    assert not page.pub_empty_label.isHidden()  # لا توجد مفاتيح عامة بعد

    # قفل الخزنة
    page.lock_btn.click()
    qapp.processEvents()
    assert not window.ctx.key_service.is_unlocked
    assert "مقفلة" in window.keystore_status.text()


def test_encrypt_and_decrypt_through_pages(window: MainWindow, qapp: QApplication, tmp_path: Path) -> None:
    source = tmp_path / "ui-secret.txt"
    source.write_text("واجهة عربية " * 200, encoding="utf-8")

    enc_dir = tmp_path / "enc"
    enc_dir.mkdir()
    encrypt_page = window.pages[0]
    window.go_to(0)
    encrypt_page.drop.set_path(str(source))
    encrypt_page.protection.password.setText("Str0ng#Pass!2027")
    encrypt_page.protection.confirm.setText("Str0ng#Pass!2027")
    assert encrypt_page.output_edit.text().endswith(".ucs")
    encrypt_page.output_edit.setText(str(enc_dir / "ui-secret.ucs"))
    encrypt_page.encrypt_btn.click()
    _pump(qapp, lambda: not window.runner.is_busy and "تم تشفير الملف بنجاح" in encrypt_page.result_label.text(), timeout=30)
    out_path = Path(encrypt_page.output_edit.text())
    assert out_path.is_file()
    assert encrypt_page.result_label.property("badge") == "ok"
    assert "تشفير الملف" in window.log_panel.text.toPlainText()

    decrypt_page = window.pages[1]
    window.go_to(1)
    decrypt_page.drop.set_path(str(out_path))
    _pump(qapp, lambda: decrypt_page._info is not None)
    assert decrypt_page.decrypt_btn.isEnabled()
    assert "AES-256-GCM" in decrypt_page.info_label.text()
    decrypt_page.unwrap.password.setText("Str0ng#Pass!2027")
    decrypt_page.decrypt_btn.click()
    _pump(qapp, lambda: not window.runner.is_busy and "تم فك التشفير بنجاح" in decrypt_page.result_label.text(), timeout=30)
    restored = enc_dir / source.name
    assert restored.is_file()
    assert restored.read_bytes() == source.read_bytes()
    assert str(restored) in decrypt_page.result_label.text()
    assert "فك تشفير الملف" in window.log_panel.text.toPlainText()

    # كلمة مرور خاطئة عبر الواجهة تعرض رسالة خطأ ولا تنتج ملفاً
    decrypt_page.drop.clear()
    decrypt_page.drop.set_path(str(out_path))
    _pump(qapp, lambda: decrypt_page._info is not None)
    restored.unlink()
    decrypt_page.unwrap.password.setText("Wrong#Pass!2027")
    decrypt_page.decrypt_btn.click()
    _pump(
        qapp,
        lambda: not window.runner.is_busy
        and decrypt_page.result_label.property("badge") == "error"
        and bool(decrypt_page.result_label.text()),
        timeout=30,
    )
    assert not restored.exists()


def test_protection_selector_validation(window: MainWindow, qapp: QApplication) -> None:
    page = window.pages[0]
    selector = page.protection
    selector.password.setText("short")
    selector.confirm.setText("short")
    ok, msg = selector.validate()
    assert not ok and "قصيرة" in msg
    selector.password.setText("Str0ng#Pass!2027")
    selector.confirm.setText("Different#Pass!2027")
    ok, msg = selector.validate()
    assert not ok and "متطابقتين" in msg
    selector.confirm.setText("Str0ng#Pass!2027")
    ok, _ = selector.validate()
    assert ok

    selector.rb_key.setChecked(True)
    ok, msg = selector.validate()
    assert not ok and "مفتاح" in msg


def test_settings_page_validates_and_saves(window: MainWindow, qapp: QApplication) -> None:
    page = window.pages[5]
    window.go_to(5)
    page.iterations_spin.setValue(5)
    page.save_btn.click()
    qapp.processEvents()
    assert window.ctx.settings_store.settings.argon_iterations == 5
    page.reset_btn.click()
    qapp.processEvents()
    assert window.ctx.settings_store.settings.argon_iterations == 3


def test_theme_switch_persists_between_sessions(qapp: QApplication, data_dir: Path, fast_params) -> None:
    ctx = AppContext(data_dir)
    ctx.settings_store.settings.set_argon_params(fast_params)
    ctx.settings_store.update_theme("dark")
    ctx.settings_store.save()
    win = MainWindow(ctx)
    qapp.processEvents()
    assert qapp.styleSheet() == load_stylesheet("dark")
    win.close()
    qapp.processEvents()
