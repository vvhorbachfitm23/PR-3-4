"""Сховище симетричних ключів із захистом майстер-паролем і ротацією.

Схема зберігання (keystore.json):

    майстер-пароль --scrypt(salt_16B, N=2^15, r=8, p=1)--> KEK (256 біт)
    кожен ключ даних (DEK) = secrets.token_bytes()  (CSPRNG ОС: /dev/urandom / getrandom)
    у файлі DEK зберігається лише в "обгорнутому" вигляді:
        wrap = AES-256-GCM(KEK, nonce_12B, DEK, AAD = key_id|label|bits)

Отже, у файлі немає жодного ключа у відкритому вигляді; без пароля файл марний,
а будь-яка підміна метаданих (мітки, розміру) ламає тег GCM.

Життєвий цикл ключа:  active -> retired -> (revoked)
  * active  – використовується для нових шифрувань (рівно один на мітку);
  * retired – тільки для розшифрування старих даних (після ротації);
  * revoked – заборонений для будь-яких операцій (компрометація).
Автоматична ротація: якщо активний ключ старший за max_age_days або
використаний більше max_uses разів, під час наступного шифрування створюється
новий ключ, а старий переводиться в retired.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import (CorruptedDataError, KeyNotFoundError, KeyPolicyError,
                     ValidationError, WrongPasswordError)
from .logger import log_event

DEFAULT_PATH = os.environ.get("CRYPTOSUITE_KEYSTORE", "keystore.json")
VERIFIER_PLAINTEXT = b"cryptosuite-keystore-v1"
ALLOWED_BITS = (128, 192, 256)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


@dataclass
class KeyMeta:
    key_id: str
    label: str
    bits: int
    created: str
    expires: str
    status: str = "active"
    uses: int = 0
    retired_at: Optional[str] = None


class KeyStore:
    def __init__(self, path: str, data: dict, kek: bytes):
        self.path = path
        self._data = data
        self._kek = kek

    # ------------------------------------------------------------------ створення / відкриття
    @staticmethod
    def _derive_kek(password: str, kdf: dict) -> bytes:
        return Scrypt(salt=bytes.fromhex(kdf["salt"]), length=32,
                      n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(password.encode("utf-8"))

    @classmethod
    def create(cls, password: str, path: str = DEFAULT_PATH, *, max_age_days: int = 90,
               max_uses: int = 100_000, scrypt_n: int = 2 ** 15) -> "KeyStore":
        if os.path.exists(path):
            raise ValidationError(f"Сховище {path} вже існує")
        if len(password) < 8:
            raise ValidationError("Майстер-пароль має містити щонайменше 8 символів")
        kdf = {"name": "scrypt", "salt": secrets.token_bytes(16).hex(), "n": scrypt_n, "r": 8, "p": 1}
        kek = cls._derive_kek(password, kdf)
        nonce = secrets.token_bytes(12)
        verifier = {"nonce": nonce.hex(), "ct": AESGCM(kek).encrypt(nonce, VERIFIER_PLAINTEXT, None).hex()}
        data = {"version": 1, "kdf": kdf, "verifier": verifier,
                "policy": {"max_age_days": max_age_days, "max_uses": max_uses}, "keys": []}
        ks = cls(path, data, kek)
        ks._save()
        log_event("keystore.create", path=path, kdf="scrypt", n=scrypt_n)
        return ks

    @classmethod
    def open(cls, password: str, path: str = DEFAULT_PATH) -> "KeyStore":
        if not os.path.exists(path):
            raise KeyNotFoundError(f"Сховище {path} не знайдено. Створіть: keystore init")
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            kdf, ver = data["kdf"], data["verifier"]
        except (json.JSONDecodeError, KeyError) as e:
            raise CorruptedDataError(f"Пошкоджений файл сховища: {e}") from e
        kek = cls._derive_kek(password, kdf)
        try:
            AESGCM(kek).decrypt(bytes.fromhex(ver["nonce"]), bytes.fromhex(ver["ct"]), None)
        except InvalidTag:
            log_event("keystore.open", status="fail", level=logging.WARNING, reason="wrong password")
            raise WrongPasswordError("Неправильний майстер-пароль сховища") from None
        return cls(path, data, kek)

    @classmethod
    def open_or_create(cls, password: str, path: str = DEFAULT_PATH, **kw) -> "KeyStore":
        return cls.open(password, path) if os.path.exists(path) else cls.create(password, path, **kw)

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # права лише власнику
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self._data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)  # атомарний запис

    # ------------------------------------------------------------------ обгортання ключів
    @staticmethod
    def _aad(m: dict) -> bytes:
        return f"{m['key_id']}|{m['label']}|{m['bits']}".encode()

    def _wrap(self, meta: dict, key: bytes) -> dict:
        nonce = secrets.token_bytes(12)
        return {"nonce": nonce.hex(), "ct": AESGCM(self._kek).encrypt(nonce, key, self._aad(meta)).hex()}

    def _unwrap(self, entry: dict) -> bytes:
        try:
            return AESGCM(self._kek).decrypt(bytes.fromhex(entry["wrap"]["nonce"]),
                                             bytes.fromhex(entry["wrap"]["ct"]), self._aad(entry))
        except InvalidTag:
            raise CorruptedDataError(f"Запис ключа {entry['key_id']} пошкоджено або підмінено") from None

    # ------------------------------------------------------------------ операції з ключами
    @property
    def policy(self) -> dict:
        return self._data["policy"]

    def list_keys(self) -> list[KeyMeta]:
        return [KeyMeta(**{k: v for k, v in e.items() if k != "wrap"}) for e in self._data["keys"]]

    def new_key(self, label: str, bits: int = 256) -> tuple[KeyMeta, bytes]:
        if bits not in ALLOWED_BITS:
            raise ValidationError(f"Розмір ключа AES має бути одним із {ALLOWED_BITS}")
        if not label or not label.replace("-", "").replace("_", "").isalnum():
            raise ValidationError("Мітка ключа: лише літери, цифри, '-' та '_'")
        # попередній активний ключ із цією міткою -> retired
        for e in self._data["keys"]:
            if e["label"] == label and e["status"] == "active":
                e["status"], e["retired_at"] = "retired", _iso(_now())
        key = secrets.token_bytes(bits // 8)          # CSPRNG
        now = _now()
        meta = KeyMeta(key_id=secrets.token_hex(8), label=label, bits=bits, created=_iso(now),
                       expires=_iso(now + timedelta(days=self.policy["max_age_days"])))
        entry = asdict(meta)
        entry["wrap"] = self._wrap(entry, key)
        self._data["keys"].append(entry)
        self._save()
        log_event("key.new", key_id=meta.key_id, label=label, bits=bits)
        return meta, key

    def rotate(self, label: str, bits: Optional[int] = None) -> tuple[KeyMeta, bytes]:
        cur = self._find_active(label)
        new_bits = bits or (cur["bits"] if cur else 256)
        meta, key = self.new_key(label, new_bits)
        log_event("key.rotate", label=label, old_key_id=cur["key_id"] if cur else None,
                  new_key_id=meta.key_id)
        return meta, key

    def revoke(self, key_id: str) -> None:
        e = self._find_id(key_id)
        e["status"] = "revoked"
        self._save()
        log_event("key.revoke", key_id=key_id, label=e["label"])

    def _find_active(self, label: str) -> Optional[dict]:
        return next((e for e in self._data["keys"] if e["label"] == label and e["status"] == "active"), None)

    def _find_id(self, key_id: str) -> dict:
        e = next((e for e in self._data["keys"] if e["key_id"] == key_id), None)
        if e is None:
            raise KeyNotFoundError(f"Ключ з id={key_id} відсутній у сховищі")
        return e

    def _needs_rotation(self, e: dict) -> Optional[str]:
        if _now() >= datetime.fromisoformat(e["expires"]):
            return "expired"
        if e["uses"] >= self.policy["max_uses"]:
            return "max_uses"
        return None

    def key_for_encryption(self, label: str, auto_create: bool = True, bits: int = 256) -> tuple[KeyMeta, bytes]:
        """Повертає активний ключ мітки; за потреби автоматично ротує."""
        e = self._find_active(label)
        if e is None:
            if not auto_create:
                raise KeyNotFoundError(f"Немає активного ключа з міткою '{label}'")
            return self.new_key(label, bits)
        reason = self._needs_rotation(e)
        if reason:
            log_event("key.auto_rotate", label=label, key_id=e["key_id"], reason=reason)
            return self.rotate(label)
        e["uses"] += 1
        self._save()
        return KeyMeta(**{k: v for k, v in e.items() if k != "wrap"}), self._unwrap(e)

    def key_for_decryption(self, key_id: str) -> tuple[KeyMeta, bytes]:
        e = self._find_id(key_id)
        if e["status"] == "revoked":
            log_event("key.use_revoked", status="fail", level=logging.WARNING, key_id=key_id)
            raise KeyPolicyError(f"Ключ {key_id} відкликано – використання заборонено")
        return KeyMeta(**{k: v for k, v in e.items() if k != "wrap"}), self._unwrap(e)

    def change_password(self, new_password: str) -> None:
        """Зміна майстер-пароля: новий salt, новий KEK, переобгортання всіх ключів."""
        if len(new_password) < 8:
            raise ValidationError("Майстер-пароль має містити щонайменше 8 символів")
        keys = [(e, self._unwrap(e)) for e in self._data["keys"]]
        kdf = dict(self._data["kdf"], salt=secrets.token_bytes(16).hex())
        self._kek = self._derive_kek(new_password, kdf)
        nonce = secrets.token_bytes(12)
        self._data["kdf"] = kdf
        self._data["verifier"] = {"nonce": nonce.hex(),
                                  "ct": AESGCM(self._kek).encrypt(nonce, VERIFIER_PLAINTEXT, None).hex()}
        for e, k in keys:
            e["wrap"] = self._wrap(e, k)
        self._save()
        log_event("keystore.change_password", keys=len(keys))
