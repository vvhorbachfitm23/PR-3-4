"""Гібридне шифрування: AES-256-GCM для даних + асиметричне обгортання ключа.

Відправник:
  1. генерує випадковий одноразовий ключ AES-256 і nonce (CSPRNG);
  2. шифрує ключ публічним ключем отримувача (RSA-OAEP або ECIES);
  3. шифрує вміст AES-256-GCM; заголовок (разом з обгорнутим ключем) – AAD;
  4. (необов'язково) підписує весь контейнер своїм приватним ключем.
Отримувач:
  1. перевіряє, що контейнер адресовано саме йому (відбиток публічного ключа);
  2. (якщо є підпис) перевіряє підпис публічним ключем відправника;
  3. розгортає AES-ключ своїм приватним ключем і розшифровує дані.

Формат:  'CHY2' | u16 hl | header(JSON) | u32 ctlen | ct||tag | u16 siglen | sig
"""
from __future__ import annotations

import base64
import json
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import asymmetric as asym
from .errors import CorruptedDataError, IntegrityError, RecipientMismatchError, SignatureError

MAGIC = b"CHY2"
VERSION = 2


def _kem_name(pub) -> str:
    info = asym.key_info(pub)
    return f"RSA-OAEP-SHA256 ({info['bits']})" if isinstance(pub, rsa.RSAPublicKey) else f"ECIES ({info['type']})"


def encrypt(data: bytes, recipient_pub, signer_priv=None) -> tuple[bytes, dict]:
    aes_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    wrapped = asym.encrypt(recipient_pub, aes_key)
    header = {"v": VERSION, "alg": "AES-256-GCM", "kem": _kem_name(recipient_pub),
              "recipient": asym.fingerprint(recipient_pub),
              "wrapped_key": base64.b64encode(wrapped).decode(), "nonce": nonce.hex()}
    if signer_priv is not None:
        header["signer"] = asym.fingerprint(signer_priv)
        header["sig_alg"] = asym.sign_alg(signer_priv)
    hb = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    head = MAGIC + struct.pack(">H", len(hb)) + hb
    ct = AESGCM(aes_key).encrypt(nonce, data, head)
    body = head + struct.pack(">I", len(ct)) + ct
    sig = asym.sign(signer_priv, body) if signer_priv is not None else b""
    return body + struct.pack(">H", len(sig)) + sig, header


def parse(blob: bytes) -> tuple[dict, bytes, bytes, bytes, bytes]:
    """-> (header, head_bytes, ciphertext, signed_part, signature)"""
    try:
        if blob[:4] != MAGIC:
            raise CorruptedDataError("Невідомий формат: це не гібридний контейнер CHY2")
        (hl,) = struct.unpack(">H", blob[4:6])
        head = blob[:6 + hl]
        header = json.loads(head[6:].decode())
        off = 6 + hl
        (cl,) = struct.unpack(">I", blob[off:off + 4])
        ct = blob[off + 4: off + 4 + cl]
        if len(ct) != cl:
            raise CorruptedDataError("Контейнер обрізано (неповний шифротекст)")
        signed = blob[:off + 4 + cl]
        (sl,) = struct.unpack(">H", blob[off + 4 + cl: off + 6 + cl])
        sig = blob[off + 6 + cl: off + 6 + cl + sl]
        if len(sig) != sl:
            raise CorruptedDataError("Контейнер обрізано (неповний підпис)")
        return header, head, ct, signed, sig
    except CorruptedDataError:
        raise
    except Exception as e:  # noqa: BLE001
        raise CorruptedDataError(f"Пошкоджений гібридний контейнер: {e!r}") from None


def decrypt(blob: bytes, recipient_priv, signer_pub=None, require_signature: bool = False) -> tuple[bytes, dict]:
    header, head, ct, signed, sig = parse(blob)
    info = {"header": header, "signature": "відсутній"}
    if header.get("recipient") != asym.fingerprint(recipient_priv):
        raise RecipientMismatchError(
            f"Повідомлення адресоване ключу {header.get('recipient')}, а не {asym.fingerprint(recipient_priv)}")
    if sig:
        if signer_pub is not None:
            if header.get("signer") != asym.fingerprint(signer_pub):
                raise SignatureError("Підпис створено іншим ключем, ніж вказаний публічний ключ відправника")
            asym.verify(signer_pub, signed, sig)
            info["signature"] = "дійсний"
        else:
            info["signature"] = "присутній, але не перевірено (не вказано ключ відправника)"
    elif require_signature:
        raise SignatureError("Контейнер не підписаний, а підпис вимагається")
    aes_key = asym.decrypt(recipient_priv, base64.b64decode(header["wrapped_key"]))
    try:
        pt = AESGCM(aes_key).decrypt(bytes.fromhex(header["nonce"]), ct, head)
    except InvalidTag:
        raise IntegrityError("AES-GCM тег не збігся: вміст пошкоджено або підмінено") from None
    return pt, info
