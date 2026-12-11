"""Асиметрична криптографія: RSA та ECC.

Типи ключів (KEY_TYPES):
  rsa-2048 / rsa-3072 / rsa-4096 – шифрування RSA-OAEP(SHA-256), підпис RSA-PSS(SHA-256);
  ec-p256 / ec-p384 / ec-p521   – підпис ECDSA, шифрування ECIES (ECDH ефемерний + HKDF + AES-GCM);
  ed25519                       – лише підпис (EdDSA);
  x25519                        – лише шифрування (ECIES на Curve25519).

Приватні ключі зберігаються у PEM (PKCS#8), зашифрованому паролем
(BestAvailableEncryption -> AES-256-CBC + PBKDF2/scrypt залежно від версії OpenSSL),
публічні – у PEM (SubjectPublicKeyInfo), за бажанням також DER або OpenSSH.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import struct
from typing import Union

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import (CorruptedDataError, IntegrityError, KeyFormatError, SignatureError,
                     ValidationError, WrongPasswordError)

KEY_TYPES = ("rsa-2048", "rsa-3072", "rsa-4096", "ec-p256", "ec-p384", "ec-p521", "ed25519", "x25519")
_CURVES = {"ec-p256": ec.SECP256R1, "ec-p384": ec.SECP384R1, "ec-p521": ec.SECP521R1}
_EC_HASH = {"secp256r1": hashes.SHA256, "secp384r1": hashes.SHA384, "secp521r1": hashes.SHA512}
ECIES_MAGIC = b"CEC1"

PrivateKey = Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey,
                   x25519.X25519PrivateKey]
PublicKey = Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey,
                  x25519.X25519PublicKey]

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


# ---------------------------------------------------------------------- генерація
def generate(kind: str = "rsa-3072") -> PrivateKey:
    kind = kind.lower()
    if kind.startswith("rsa-"):
        bits = int(kind.split("-")[1])
        if bits < 2048:
            raise ValidationError("RSA < 2048 біт вважається небезпечним")
        return rsa.generate_private_key(public_exponent=65537, key_size=bits)
    if kind in _CURVES:
        return ec.generate_private_key(_CURVES[kind]())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if kind == "x25519":
        return x25519.X25519PrivateKey.generate()
    raise ValidationError(f"Невідомий тип ключа '{kind}'. Доступні: {', '.join(KEY_TYPES)}")


# ---------------------------------------------------------------------- серіалізація
def private_to_pem(priv: PrivateKey, password: str) -> bytes:
    if not password or len(password) < 8:
        raise ValidationError("Пароль для приватного ключа має містити щонайменше 8 символів")
    return priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.BestAvailableEncryption(password.encode()))


def public_to_bytes(pub: PublicKey, fmt: str = "PEM") -> bytes:
    fmt = fmt.upper()
    if fmt == "PEM":
        return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    if fmt == "DER":
        return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if fmt == "OPENSSH":
        try:
            return pub.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        except (ValueError, UnsupportedAlgorithm):
            raise ValidationError("Цей тип ключа не підтримує формат OpenSSH") from None
    raise ValidationError("Формат експорту: PEM, DER або OpenSSH")


def save_keypair(priv: PrivateKey, priv_path: str, pub_path: str, password: str) -> None:
    for p in (priv_path, pub_path):
        d = os.path.dirname(p)
        if d:
            os.makedirs(d, exist_ok=True)
    pem = private_to_pem(priv, password)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    with open(pub_path, "wb") as f:
        f.write(public_to_bytes(priv.public_key(), "PEM"))


def load_private_bytes(data: bytes, password: str) -> PrivateKey:
    if b"-----BEGIN" not in data:
        raise KeyFormatError("Файл не схожий на PEM (немає '-----BEGIN ...')")
    if b"PUBLIC KEY" in data and b"PRIVATE KEY" not in data:
        raise KeyFormatError("Очікувався приватний ключ, а отримано публічний")
    try:
        return serialization.load_pem_private_key(data, password=password.encode() if password else None)
    except TypeError:
        # ключ зашифрований, а пароль не дали (або навпаки)
        raise WrongPasswordError("Приватний ключ зашифровано: потрібен пароль") from None
    except ValueError as e:
        msg = str(e).lower()
        if "password" in msg or "decrypt" in msg:
            raise WrongPasswordError("Неправильний пароль до приватного ключа") from None
        raise KeyFormatError("Пошкоджений або непідтримуваний PEM приватного ключа: " + str(e).split(".")[0]) from None
    except UnsupportedAlgorithm as e:
        raise KeyFormatError(f"Непідтримуваний алгоритм ключа: {e}") from None


def load_private(path: str, password: str) -> PrivateKey:
    with open(path, "rb") as f:
        return load_private_bytes(f.read(), password)


def load_public_bytes(data: bytes) -> PublicKey:
    try:
        if data.strip().startswith(b"-----BEGIN"):
            if b"PRIVATE KEY" in data:
                raise KeyFormatError("Очікувався публічний ключ, а отримано приватний (не передавайте його!)")
            return serialization.load_pem_public_key(data)
        if data.startswith((b"ssh-", b"ecdsa-")):
            return serialization.load_ssh_public_key(data)
        return serialization.load_der_public_key(data)
    except KeyFormatError:
        raise
    except (ValueError, UnsupportedAlgorithm) as e:
        raise KeyFormatError("Неправильний формат публічного ключа (очікується PEM/DER/OpenSSH): "
                             + str(e).split(".")[0]) from None


def load_public(path: str) -> PublicKey:
    with open(path, "rb") as f:
        return load_public_bytes(f.read())


def fingerprint(key: Union[PrivateKey, PublicKey]) -> str:
    pub = key.public_key() if hasattr(key, "public_key") else key
    der = public_to_bytes(pub, "DER")
    return "SHA256:" + hashlib.sha256(der).hexdigest()[:32]


def key_info(key: Union[PrivateKey, PublicKey]) -> dict:
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, rsa.RSAPublicKey):
        t, bits = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        t, bits = f"ECC {pub.curve.name}", pub.curve.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        t, bits = "Ed25519", 255
    else:
        t, bits = "X25519", 255
    return {"type": t, "bits": bits, "fingerprint": fingerprint(pub),
            "can_sign": not isinstance(pub, x25519.X25519PublicKey),
            "can_encrypt": not isinstance(pub, ed25519.Ed25519PublicKey)}


# ---------------------------------------------------------------------- шифрування
def rsa_max_plaintext(pub: rsa.RSAPublicKey) -> int:
    return pub.key_size // 8 - 2 * 32 - 2   # OAEP(SHA-256): k - 2*hLen - 2


def _ecies_kdf(shared: bytes, eph: bytes, rcpt: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None, info=b"cryptosuite-ecies|" + eph + rcpt).derive(shared)


def _pub_raw(pub) -> bytes:
    if isinstance(pub, x25519.X25519PublicKey):
        return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def encrypt(pub: PublicKey, data: bytes) -> bytes:
    """RSA-OAEP для RSA; ECIES для EC/X25519. Для невеликих даних (ключів, коротких текстів)."""
    if isinstance(pub, rsa.RSAPublicKey):
        limit = rsa_max_plaintext(pub)
        if len(data) > limit:
            raise ValidationError(f"RSA-{pub.key_size}-OAEP шифрує не більше {limit} Б; "
                                  f"для більших даних використовуйте гібридний режим")
        return pub.encrypt(data, _OAEP)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        eph = ec.generate_private_key(pub.curve)
        shared = eph.exchange(ec.ECDH(), pub)
    elif isinstance(pub, x25519.X25519PublicKey):
        eph = x25519.X25519PrivateKey.generate()
        shared = eph.exchange(pub)
    else:
        raise ValidationError("Ed25519 – ключ лише для підпису; для шифрування використайте X25519/EC/RSA")
    eph_raw, rcpt_raw = _pub_raw(eph.public_key()), _pub_raw(pub)
    k = _ecies_kdf(shared, eph_raw, rcpt_raw)
    nonce = secrets.token_bytes(12)
    return ECIES_MAGIC + struct.pack(">H", len(eph_raw)) + eph_raw + nonce + AESGCM(k).encrypt(nonce, data, eph_raw)


def decrypt(priv: PrivateKey, blob: bytes) -> bytes:
    if isinstance(priv, rsa.RSAPrivateKey):
        if len(blob) != priv.key_size // 8:
            raise CorruptedDataError(f"Довжина RSA-шифротексту {len(blob)} Б ≠ {priv.key_size // 8} Б")
        try:
            return priv.decrypt(blob, _OAEP)
        except ValueError:
            raise IntegrityError("RSA-OAEP: дешифрування не вдалося (не той ключ або пошкоджені дані)") from None
    if not blob.startswith(ECIES_MAGIC) or len(blob) < 6:
        raise CorruptedDataError("Невідомий формат ECIES-контейнера")
    (el,) = struct.unpack(">H", blob[4:6])
    eph_raw = blob[6:6 + el]
    nonce, ct = blob[6 + el:18 + el], blob[18 + el:]
    try:
        if isinstance(priv, ec.EllipticCurvePrivateKey):
            eph = ec.EllipticCurvePublicKey.from_encoded_point(priv.curve, eph_raw)
            shared = priv.exchange(ec.ECDH(), eph)
        elif isinstance(priv, x25519.X25519PrivateKey):
            shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(eph_raw))
        else:
            raise ValidationError("Цей ключ не підтримує дешифрування")
    except ValueError:
        raise CorruptedDataError("Пошкоджений ефемерний ключ ECIES") from None
    k = _ecies_kdf(shared, eph_raw, _pub_raw(priv.public_key()))
    try:
        return AESGCM(k).decrypt(nonce, ct, eph_raw)
    except InvalidTag:
        raise IntegrityError("ECIES: тег не збігся (не той ключ або пошкоджені дані)") from None


# ---------------------------------------------------------------------- підпис
def sign_alg(key) -> str:
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-PSS-SHA256 ({pub.key_size})"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{_EC_HASH[pub.curve.name]().name.upper()} ({pub.curve.name})"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return "n/a"


def sign(priv: PrivateKey, data: bytes) -> bytes:
    if isinstance(priv, rsa.RSAPrivateKey):
        return priv.sign(data, _PSS, hashes.SHA256())
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        return priv.sign(data, ec.ECDSA(_EC_HASH[priv.curve.name]()))
    if isinstance(priv, ed25519.Ed25519PrivateKey):
        return priv.sign(data)
    raise ValidationError("X25519 – ключ лише для обміну/шифрування; для підпису використайте Ed25519/EC/RSA")


def verify(pub: PublicKey, data: bytes, signature: bytes) -> bool:
    """Повертає True або піднімає SignatureError."""
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, _PSS, hashes.SHA256())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, data, ec.ECDSA(_EC_HASH[pub.curve.name]()))
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(signature, data)
        else:
            raise ValidationError("Цей ключ не підтримує перевірку підпису")
    except InvalidSignature:
        raise SignatureError("Підпис НЕДІЙСНИЙ: дані змінено або підпис створено іншим ключем") from None
    return True
