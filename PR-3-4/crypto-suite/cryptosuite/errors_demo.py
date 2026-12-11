"""Демонстрація обробки виняткових ситуацій.

Кожен сценарій навмисно створює помилку і перевіряє, що модуль піднімає
очікуваний власний виняток із зрозумілим повідомленням, а подію записано в журнал.
"""
from __future__ import annotations

import base64
import os
import secrets
import tempfile
from typing import Callable

from . import asymmetric as asym
from . import hybrid
from . import service
from . import symmetric as sym
from .errors import (CorruptedDataError, CryptoSuiteError, IntegrityError, KeyFormatError, KeyPolicyError,
                     RecipientMismatchError, SignatureError, ValidationError, WrongPasswordError)
from .keystore import KeyStore
from .logger import log_event


def run() -> list[dict]:
    rows: list[dict] = []
    tmp = tempfile.mkdtemp(prefix="cs_demo_")
    P = lambda *n: os.path.join(tmp, *n)  # noqa: E731

    def case(title: str, expected: type, fn: Callable[[], object]) -> None:
        try:
            fn()
            got, msg, ok = "немає винятку", "-", False
        except CryptoSuiteError as e:
            got, msg, ok = type(e).__name__, str(e), isinstance(e, expected)
        except Exception as e:  # noqa: BLE001 – необроблений виняток = провал сценарію
            got, msg, ok = f"НЕОБРОБЛЕНИЙ {type(e).__name__}", str(e), False
        log_event("demo.error_case", status="ok" if ok else "fail", case=title, expected=expected.__name__, got=got)
        rows.append({"case": title, "expected": expected.__name__, "got": got, "ok": ok, "message": msg})

    key = secrets.token_bytes(32)
    data = b"Confidential report: 42" * 10
    rsa = asym.generate("rsa-2048")
    asym.save_keypair(rsa, P("rsa.pem"), P("rsa.pub.pem"), "correct-horse")
    other = asym.generate("rsa-2048")
    asym.save_keypair(other, P("other.pem"), P("other.pub.pem"), "other-pass1")
    with open(P("not_a_key.pem"), "w") as f:
        f.write("hello, I am not a key\n")
    with open(P("broken.pem"), "w") as f:
        f.write("-----BEGIN PUBLIC KEY-----\nAAAAinvalidbase64!!\n-----END PUBLIC KEY-----\n")

    # --- 1. формат ключів
    case("Ключ AES не у форматі base64", KeyFormatError, lambda: sym.key_from_b64("@@@не-base64@@@"))
    case("Ключ AES неправильної довжини (160 біт)", KeyFormatError,
         lambda: sym.key_from_b64(base64.b64encode(os.urandom(20)).decode()))
    case("Публічний ключ – не PEM (текстовий файл)", KeyFormatError, lambda: asym.load_public(P("not_a_key.pem")))
    case("Пошкоджений PEM публічного ключа", KeyFormatError, lambda: asym.load_public(P("broken.pem")))
    case("Приватний ключ замість публічного", KeyFormatError, lambda: asym.load_public(P("rsa.pem")))
    case("Неправильний пароль до приватного ключа", WrongPasswordError,
         lambda: asym.load_private(P("rsa.pem"), "wrong-password"))
    case("Непідтримуваний режим шифрування 'ECB'", ValidationError, lambda: sym.encrypt(data, key, "ECB"))

    # --- 2. пошкоджені дані
    def tamper(mode: str, pos: int = -40):
        b = bytearray(sym.encrypt(data, key, mode))
        b[pos] ^= 0x01
        return sym.decrypt(bytes(b), key)

    case("Змінено 1 біт шифротексту (AES-GCM)", IntegrityError, lambda: tamper("GCM"))
    case("Змінено 1 біт шифротексту (AES-CBC+HMAC)", IntegrityError, lambda: tamper("CBC-HMAC"))
    case("Змінено 1 біт шифротексту (AES-CTR+HMAC)", IntegrityError, lambda: tamper("CTR-HMAC"))

    def header_swap():
        b = sym.encrypt(data, key, "GCM")
        return sym.decrypt(b.replace(b'"key_id":"raw"', b'"key_id":"rAw"'), key)

    case("Підмінено заголовок (AAD) контейнера", IntegrityError, header_swap)
    case("Обрізаний файл шифротексту", CorruptedDataError, lambda: sym.decrypt(sym.encrypt(data, key)[:30], key))
    case("Дешифрування файлу, що не є контейнером", CorruptedDataError, lambda: sym.decrypt(b"plain text file", key))
    case("Дешифрування чужим ключем", IntegrityError,
         lambda: sym.decrypt(sym.encrypt(data, key), secrets.token_bytes(32)))

    # --- 3. автентифікація / підпис
    sig = asym.sign(rsa, data)
    case("Повідомлення змінено після підпису", SignatureError,
         lambda: asym.verify(rsa.public_key(), data + b"!", sig))
    case("Перевірка підпису чужим публічним ключем", SignatureError,
         lambda: asym.verify(other.public_key(), data, sig))
    case("Гібрид: повідомлення для іншого отримувача", RecipientMismatchError,
         lambda: hybrid.decrypt(hybrid.encrypt(data, rsa.public_key())[0], other))

    def wrapped_key_tamper():
        blob = bytearray(hybrid.encrypt(data, rsa.public_key())[0])
        blob[-30] ^= 0x01  # біт у шифротексті вмісту
        return hybrid.decrypt(bytes(blob), rsa)

    case("Гібрид: пошкоджено вміст", IntegrityError, wrapped_key_tamper)

    def forged_sender():
        blob, _ = hybrid.encrypt(data, rsa.public_key(), signer_priv=other)
        return hybrid.decrypt(blob, rsa, signer_pub=rsa.public_key())

    case("Гібрид: підпис іншого відправника", SignatureError, forged_sender)
    case("RSA-OAEP: дані більші за допустимі", ValidationError,
         lambda: asym.encrypt(rsa.public_key(), b"x" * 300))

    # --- 4. політика ключів
    ks = KeyStore.create("master-pass-1", P("ks.json"), scrypt_n=2 ** 14)
    meta, _ = ks.new_key("demo")
    blob_path = P("x.enc")
    service.sym_encrypt(data, blob_path, "GCM", ks=ks, label="demo")
    ks.rotate("demo")
    ks.revoke(meta.key_id)
    case("Дешифрування відкликаним ключем", KeyPolicyError, lambda: service.sym_decrypt(blob_path, None, ks=ks))
    case("Неправильний майстер-пароль сховища", WrongPasswordError, lambda: KeyStore.open("bad-pass", P("ks.json")))
    case("Через service: невірний пароль (журналюється)", WrongPasswordError,
         lambda: service.asym_sign(data, P("rsa.pem"), "nope-nope", P("s.sig")))
    return rows
