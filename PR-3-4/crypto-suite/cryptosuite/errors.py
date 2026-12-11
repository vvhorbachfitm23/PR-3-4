"""Власна ієрархія винятків модуля.

Усі низькорівневі винятки бібліотеки `cryptography` (InvalidTag, InvalidSignature,
ValueError під час розбору PEM тощо) перехоплюються і перетворюються на зрозумілі
користувачу винятки нижче. Це дозволяє застосунку обробляти помилки однаково,
журналювати їх і не "світити" внутрішні деталі.
"""


class CryptoSuiteError(Exception):
    """Базовий виняток модуля."""

    code = "CRYPTO_ERROR"


class KeyFormatError(CryptoSuiteError):
    """Неправильний формат ключа (PEM, base64, довжина)."""

    code = "KEY_FORMAT"


class WrongPasswordError(CryptoSuiteError):
    """Неправильний пароль до приватного ключа або сховища ключів."""

    code = "WRONG_PASSWORD"


class IntegrityError(CryptoSuiteError):
    """Порушено цілісність/автентичність шифротексту (тег GCM, HMAC)."""

    code = "INTEGRITY"


class SignatureError(CryptoSuiteError):
    """Цифровий підпис недійсний."""

    code = "BAD_SIGNATURE"


class CorruptedDataError(CryptoSuiteError):
    """Пошкоджений/обрізаний контейнер, невідомий формат."""

    code = "CORRUPTED"


class KeyNotFoundError(CryptoSuiteError):
    """Ключ із вказаним id/міткою відсутній у сховищі."""

    code = "KEY_NOT_FOUND"


class KeyPolicyError(CryptoSuiteError):
    """Порушено політику використання ключа (ключ відкликано, протерміновано)."""

    code = "KEY_POLICY"


class RecipientMismatchError(CryptoSuiteError):
    """Повідомлення зашифроване для іншого отримувача (інший публічний ключ)."""

    code = "WRONG_RECIPIENT"


class ValidationError(CryptoSuiteError):
    """Некоректні вхідні дані користувача."""

    code = "VALIDATION"
