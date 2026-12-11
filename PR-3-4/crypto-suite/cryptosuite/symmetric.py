"""Симетричне шифрування з вибором режиму та контролем цілісності.

Підтримувані режими (MODES):
  GCM       – AES-GCM, AEAD: тег автентифікації 128 біт, nonce 96 біт;
  CBC-HMAC  – AES-CBC + PKCS7 + HMAC-SHA256 (схема Encrypt-then-MAC);
  CTR-HMAC  – AES-CTR + HMAC-SHA256 (Encrypt-then-MAC);
  CHACHA20  – ChaCha20-Poly1305 (AEAD, альтернатива AES без апаратного AES-NI).

Формат контейнера:
  MAGIC 'CSY2' | u16 довжина заголовка | заголовок (JSON) | тіло
  заголовок: {v, mode, alg, key_id, salt, nonce|iv}
  тіло: GCM/CHACHA20 -> шифротекст||тег(16 Б);  *-HMAC -> шифротекст||HMAC(32 Б)
Заголовок автентифікується: це AAD для AEAD-режимів та перша частина даних HMAC.

Випадковий salt (16 Б) для КОЖНОГО повідомлення: з ключа даних DEK і salt через
HKDF-SHA256 виводиться окремий одноразовий ключ повідомлення (для *-HMAC – два
незалежні ключі: шифрування і MAC). Тому навіть один DEK ніколи не використовується
напряму, а повтор (key, nonce) практично неможливий.
"""
from __future__ import annotations

import hmac as _hmac
import json
import secrets
import struct
from typing import Callable, Optional, Union

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import CorruptedDataError, IntegrityError, KeyFormatError, ValidationError

MAGIC = b"CSY2"
VERSION = 2
MODES = ("GCM", "CBC-HMAC", "CTR-HMAC", "CHACHA20")
SALT_LEN = 16
MAC_LEN = 32
MAX_HEADER = 4096

KeyResolver = Callable[[str], bytes]


def normalize_mode(mode: str) -> str:
    m = mode.strip().upper().replace("_", "-")
    aliases = {"CBC": "CBC-HMAC", "CTR": "CTR-HMAC", "CHACHA": "CHACHA20",
               "CHACHA20-POLY1305": "CHACHA20", "AES-GCM": "GCM"}
    m = aliases.get(m, m)
    if m not in MODES:
        raise ValidationError(f"Невідомий режим '{mode}'. Доступні: {', '.join(MODES)}")
    return m


def validate_key(key: bytes, mode: str) -> None:
    if not isinstance(key, (bytes, bytearray)):
        raise KeyFormatError("Ключ має бути послідовністю байтів")
    if mode == "CHACHA20" and len(key) != 32:
        raise KeyFormatError("ChaCha20-Poly1305 потребує ключ 256 біт (32 байти)")
    if len(key) not in (16, 24, 32):
        raise KeyFormatError(f"Довжина ключа AES {len(key) * 8} біт недопустима (128/192/256)")


def alg_name(mode: str, key_len: int) -> str:
    if mode == "CHACHA20":
        return "ChaCha20-Poly1305"
    return {"GCM": f"AES-{key_len * 8}-GCM", "CBC-HMAC": f"AES-{key_len * 8}-CBC+HMAC-SHA256",
            "CTR-HMAC": f"AES-{key_len * 8}-CTR+HMAC-SHA256"}[mode]


def _derive(master: bytes, salt: bytes, mode: str, key_id: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=f"cryptosuite|v{VERSION}|{mode}|{key_id}".encode()).derive(master)


def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(",", ":"), sort_keys=True).encode()
    return MAGIC + struct.pack(">H", len(blob)) + blob


def parse_header(blob: bytes) -> tuple[dict, bytes, bytes]:
    """Повертає (заголовок, сирі байти заголовка, тіло). Перевіряє формат."""
    if len(blob) < 6 or blob[:4] != MAGIC:
        raise CorruptedDataError("Невідомий формат: це не симетричний контейнер CSY2")
    (hl,) = struct.unpack(">H", blob[4:6])
    if hl > MAX_HEADER or 6 + hl > len(blob):
        raise CorruptedDataError("Заголовок пошкоджено або файл обрізано")
    raw = blob[:6 + hl]
    try:
        h = json.loads(raw[6:].decode())
        assert h["v"] == VERSION and h["mode"] in MODES
        bytes.fromhex(h["salt"])
        bytes.fromhex(h["nonce"])
    except Exception as e:  # noqa: BLE001 – будь-яка помилка розбору = пошкоджені дані
        raise CorruptedDataError(f"Некоректний заголовок контейнера: {e!r}") from None
    return h, raw, blob[6 + hl:]


def encrypt(data: bytes, key: bytes, mode: str = "GCM", key_id: str = "raw") -> bytes:
    mode = normalize_mode(mode)
    validate_key(key, mode)
    salt = secrets.token_bytes(SALT_LEN)
    klen = len(key)
    nonce_len = {"GCM": 12, "CHACHA20": 12, "CBC-HMAC": 16, "CTR-HMAC": 16}[mode]
    nonce = secrets.token_bytes(nonce_len)
    h = {"v": VERSION, "mode": mode, "alg": alg_name(mode, klen), "key_id": key_id,
         "salt": salt.hex(), "nonce": nonce.hex()}
    header = _pack_header(h)

    if mode == "GCM":
        k = _derive(key, salt, mode, key_id, klen)
        return header + AESGCM(k).encrypt(nonce, data, header)
    if mode == "CHACHA20":
        k = _derive(key, salt, mode, key_id, 32)
        return header + ChaCha20Poly1305(k).encrypt(nonce, data, header)

    # Encrypt-then-MAC: два незалежні ключі з одного DEK
    km = _derive(key, salt, mode, key_id, klen + MAC_LEN)
    enc_key, mac_key = km[:klen], km[klen:]
    if mode == "CBC-HMAC":
        padder = padding.PKCS7(128).padder()
        data = padder.update(data) + padder.finalize()
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(nonce))
    else:
        cipher = Cipher(algorithms.AES(enc_key), modes.CTR(nonce))
    e = cipher.encryptor()
    ct = e.update(data) + e.finalize()
    mac = hmac.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(ct)
    return header + ct + mac.finalize()


def decrypt(blob: bytes, key: Union[bytes, KeyResolver]) -> tuple[bytes, dict]:
    """Розшифровує контейнер. key – або байти ключа, або функція key_id -> ключ."""
    h, header, body = parse_header(blob)
    mode = h["mode"]
    k_master = key(h["key_id"]) if callable(key) else key
    validate_key(k_master, mode)
    salt, nonce = bytes.fromhex(h["salt"]), bytes.fromhex(h["nonce"])
    klen = len(k_master)

    if mode in ("GCM", "CHACHA20"):
        if len(body) < 16:
            raise CorruptedDataError("Шифротекст закороткий (немає тегу)")
        try:
            if mode == "GCM":
                return AESGCM(_derive(k_master, salt, mode, h["key_id"], klen)).decrypt(nonce, body, header), h
            return ChaCha20Poly1305(_derive(k_master, salt, mode, h["key_id"], 32)).decrypt(nonce, body, header), h
        except InvalidTag:
            raise IntegrityError("Тег автентифікації не збігся: дані пошкоджено/підмінено або ключ невірний") from None

    if len(body) < MAC_LEN:
        raise CorruptedDataError("Шифротекст закороткий (немає HMAC)")
    km = _derive(k_master, salt, mode, h["key_id"], klen + MAC_LEN)
    enc_key, mac_key = km[:klen], km[klen:]
    ct, tag = body[:-MAC_LEN], body[-MAC_LEN:]
    mac = hmac.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(ct)
    try:
        mac.verify(tag)                     # перевірка ДО розшифрування (захист від padding oracle)
    except InvalidSignature:
        raise IntegrityError("HMAC не збігся: дані пошкоджено/підмінено або ключ невірний") from None
    if mode == "CBC-HMAC":
        if len(ct) % 16:
            raise CorruptedDataError("Довжина CBC-шифротексту не кратна блоку")
        d = Cipher(algorithms.AES(enc_key), modes.CBC(nonce)).decryptor()
        padded = d.update(ct) + d.finalize()
        try:
            u = padding.PKCS7(128).unpadder()
            return u.update(padded) + u.finalize(), h
        except ValueError:
            raise CorruptedDataError("Некоректне доповнення PKCS7") from None
    d = Cipher(algorithms.AES(enc_key), modes.CTR(nonce)).decryptor()
    return d.update(ct) + d.finalize(), h


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)


def key_from_b64(s: str, mode: Optional[str] = None) -> bytes:
    """Валідація ключа, введеного користувачем у base64."""
    import base64
    import binascii
    try:
        k = base64.b64decode(s.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise KeyFormatError("Ключ не є коректним рядком base64") from None
    validate_key(k, normalize_mode(mode) if mode else "GCM")
    return k
