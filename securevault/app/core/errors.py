"""أخطاء التطبيق مع رسائل عربية واضحة للمستخدم النهائي.

ملاحظة أمنية: لا تُضمَّن المفاتيح أو كلمات المرور في أي رسالة خطأ أو سجل.
"""
from __future__ import annotations


class SecureVaultError(Exception):
    """الأصل المشترك لكل أخطاء التطبيق القابلة للعرض للمستخدم."""

    default_message = "حدث خطأ غير متوقع."

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.default_message)


class ValidationError(SecureVaultError):
    default_message = "المدخلات غير صالحة."


class InvalidFormatError(SecureVaultError):
    default_message = "صيغة الملف غير صالحة أو أن الملف تالف."


class UnsupportedAlgorithmError(SecureVaultError):
    default_message = "الخوارزمية المطلوبة غير مدعومة في هذه النسخة."


class AuthenticationError(SecureVaultError):
    default_message = "فشل التحقق: كلمة المرور أو المفتاح غير صحيح، أو أن الملف تعرّض للتعديل."


class OperationCancelled(SecureVaultError):
    default_message = "تم إلغاء العملية بواسطة المستخدم."


class KeyStoreError(SecureVaultError):
    default_message = "تعذّر إتمام العملية على خزنة المفاتيح."


class KeyStoreNotFoundError(KeyStoreError):
    default_message = "خزنة المفاتيح غير موجودة بعد. أنشئ خزنة جديدة أولاً."


class KeyStoreExistsError(KeyStoreError):
    default_message = "توجد خزنة مفاتيح بالفعل."


class KeyStoreLockedError(KeyStoreError):
    default_message = "خزنة المفاتيح مقفلة. افتحها بكلمة المرور الرئيسية أولاً."


class WrongPasswordError(KeyStoreError):
    default_message = "كلمة المرور الرئيسية غير صحيحة."


class KeyNotFoundError(KeyStoreError):
    default_message = "المفتاح المطلوب غير موجود."


class KeyTypeMismatchError(KeyStoreError):
    default_message = "نوع المفتاح لا يطابق العملية المطلوبة."


class PublicKeyImportError(KeyStoreError):
    default_message = "تعذّر استيراد المفتاح العام: الملف غير صالح."


class SignatureError(SecureVaultError):
    default_message = "فشل التحقق من التوقيع الرقمي."


class PathSecurityError(SecureVaultError):
    default_message = "اكتُشف مسار غير آمن داخل الأرشيف وتم رفض فك الضغط."
