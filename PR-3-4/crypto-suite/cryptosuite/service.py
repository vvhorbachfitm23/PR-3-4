"""Сервісний шар: високорівневі операції з вимірюванням часу і журналюванням.

Використовується і CLI, і інтерактивним меню. Кожна операція повертає словник
з деталями (алгоритм, розмір ключа, розміри даних, час), які застосунок показує
користувачу, а журнал фіксує (без секретів).
"""
from __future__ import annotations

import functools
import logging
import os
import time
from typing import Optional

from . import asymmetric as asym
from . import hybrid
from . import symmetric as sym
from .errors import CryptoSuiteError, ValidationError
from .keystore import KeyStore
from .logger import log_event


def _read(path: str) -> bytes:
    if not path or not os.path.isfile(path):
        raise ValidationError(f"Файл не знайдено: {path}")
    with open(path, "rb") as f:
        return f.read()


def _write(path: str, data: bytes) -> None:
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def operation(event: str):
    """Декоратор: міряє час, журналює успіх/помилку, додає ms у результат."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            t0 = time.perf_counter()
            try:
                res = fn(*a, **kw)
            except CryptoSuiteError as e:
                log_event(event, status="fail", level=logging.WARNING, error=e.code, detail=str(e),
                          ms=round((time.perf_counter() - t0) * 1000, 3))
                raise
            except Exception as e:
                log_event(event, status="error", level=logging.ERROR, error=type(e).__name__, detail=str(e))
                raise
            res.setdefault("ms_total", round((time.perf_counter() - t0) * 1000, 3))
            log_event(event, **{k: v for k, v in res.items() if k not in ("plaintext", "data")})
            return res
        return wrapper
    return deco


def _timed(fn, *a):
    t0 = time.perf_counter()
    r = fn(*a)
    return r, round((time.perf_counter() - t0) * 1000, 3)


# ---------------------------------------------------------------- симетрія
@operation("sym.encrypt")
def sym_encrypt(data: bytes, out_path: str, mode: str, *, ks: Optional[KeyStore] = None,
                label: str = "default", bits: int = 256, raw_key: Optional[bytes] = None,
                src: str = "<text>") -> dict:
    mode = sym.normalize_mode(mode)
    if mode == "CHACHA20":
        bits = 256
    if raw_key is not None:
        key, key_id = raw_key, "raw"
    elif ks is not None:
        meta, key = ks.key_for_encryption(label, bits=bits)
        key_id = meta.key_id
    else:
        raise ValidationError("Потрібне сховище ключів або ключ у base64")
    blob, ms = _timed(sym.encrypt, data, key, mode, key_id)
    _write(out_path, blob)
    return {"op": "encrypt", "alg": sym.alg_name(mode, len(key)), "key_bits": len(key) * 8,
            "key_id": key_id, "in": src, "out": out_path, "in_bytes": len(data),
            "out_bytes": len(blob), "overhead_bytes": len(blob) - len(data), "ms_crypto": ms}


@operation("sym.decrypt")
def sym_decrypt(in_path: str, out_path: Optional[str], *, ks: Optional[KeyStore] = None,
                raw_key: Optional[bytes] = None) -> dict:
    blob = _read(in_path)
    resolver = raw_key if raw_key is not None else (lambda kid: ks.key_for_decryption(kid)[1])
    if raw_key is None and ks is None:
        raise ValidationError("Потрібне сховище ключів або ключ у base64")
    (pt, h), ms = _timed(sym.decrypt, blob, resolver)
    if out_path:
        _write(out_path, pt)
    return {"op": "decrypt", "alg": h["alg"], "key_bits": len(raw_key) * 8 if raw_key else None,
            "key_id": h["key_id"], "in": in_path, "out": out_path or "<stdout>",
            "in_bytes": len(blob), "out_bytes": len(pt), "ms_crypto": ms, "plaintext": pt}


# ---------------------------------------------------------------- асиметрія
@operation("asym.generate")
def asym_generate(kind: str, priv_path: str, pub_path: str, password: str,
                  export: tuple[str, ...] = ()) -> dict:
    priv, ms = _timed(asym.generate, kind)
    asym.save_keypair(priv, priv_path, pub_path, password)
    exported = [pub_path]
    for fmt in export:
        ext = {"DER": ".der", "OPENSSH": ".ssh.pub"}[fmt.upper()]
        p = os.path.splitext(pub_path)[0] + ext
        _write(p, asym.public_to_bytes(priv.public_key(), fmt))
        exported.append(p)
    info = asym.key_info(priv)
    return {"op": "keygen", "alg": info["type"], "key_bits": info["bits"], "fingerprint": info["fingerprint"],
            "priv": priv_path, "pub": exported, "ms_crypto": ms}


@operation("asym.sign")
def asym_sign(data: bytes, priv_path: str, password: str, sig_path: str, src: str = "<text>") -> dict:
    priv = asym.load_private(priv_path, password)
    sig, ms = _timed(asym.sign, priv, data)
    _write(sig_path, sig)
    info = asym.key_info(priv)
    return {"op": "sign", "alg": asym.sign_alg(priv), "key_bits": info["bits"], "fingerprint": info["fingerprint"],
            "in": src, "sig": sig_path, "in_bytes": len(data), "sig_bytes": len(sig), "ms_crypto": ms}


@operation("asym.verify")
def asym_verify(data: bytes, pub_path: str, sig_path: str, src: str = "<text>") -> dict:
    pub = asym.load_public(pub_path)
    sig = _read(sig_path)
    _, ms = _timed(asym.verify, pub, data, sig)
    info = asym.key_info(pub)
    return {"op": "verify", "alg": asym.sign_alg(pub), "key_bits": info["bits"], "fingerprint": info["fingerprint"],
            "in": src, "sig": sig_path, "result": "VALID", "ms_crypto": ms}


@operation("asym.encrypt")
def asym_encrypt(data: bytes, pub_path: str, out_path: str, src: str = "<text>") -> dict:
    pub = asym.load_public(pub_path)
    ct, ms = _timed(asym.encrypt, pub, data)
    _write(out_path, ct)
    info = asym.key_info(pub)
    alg = "RSA-OAEP-SHA256" if info["type"] == "RSA" else f"ECIES ({info['type']})+AES-256-GCM"
    return {"op": "encrypt", "alg": alg, "key_bits": info["bits"], "in": src, "out": out_path,
            "in_bytes": len(data), "out_bytes": len(ct), "ms_crypto": ms}


@operation("asym.decrypt")
def asym_decrypt(in_path: str, priv_path: str, password: str, out_path: Optional[str]) -> dict:
    priv = asym.load_private(priv_path, password)
    ct = _read(in_path)
    pt, ms = _timed(asym.decrypt, priv, ct)
    if out_path:
        _write(out_path, pt)
    info = asym.key_info(priv)
    return {"op": "decrypt", "alg": info["type"], "key_bits": info["bits"], "in": in_path,
            "out": out_path or "<stdout>", "in_bytes": len(ct), "out_bytes": len(pt), "ms_crypto": ms,
            "plaintext": pt}


# ---------------------------------------------------------------- гібрид
@operation("hybrid.encrypt")
def hybrid_encrypt(data: bytes, recipient_pub_path: str, out_path: str, *, signer_priv_path: Optional[str] = None,
                   signer_password: Optional[str] = None, src: str = "<text>") -> dict:
    pub = asym.load_public(recipient_pub_path)
    signer = asym.load_private(signer_priv_path, signer_password) if signer_priv_path else None
    (blob, header), ms = _timed(hybrid.encrypt, data, pub, signer)
    _write(out_path, blob)
    return {"op": "encrypt", "alg": f"{header['alg']} + {header['kem']}", "key_bits": 256,
            "recipient": header["recipient"], "signed": bool(signer), "sig_alg": header.get("sig_alg"),
            "in": src, "out": out_path, "in_bytes": len(data), "out_bytes": len(blob),
            "overhead_bytes": len(blob) - len(data), "ms_crypto": ms}


@operation("hybrid.decrypt")
def hybrid_decrypt(in_path: str, priv_path: str, password: str, out_path: Optional[str], *,
                   signer_pub_path: Optional[str] = None, require_signature: bool = False) -> dict:
    priv = asym.load_private(priv_path, password)
    signer_pub = asym.load_public(signer_pub_path) if signer_pub_path else None
    blob = _read(in_path)
    (pt, info), ms = _timed(hybrid.decrypt, blob, priv, signer_pub, require_signature)
    if out_path:
        _write(out_path, pt)
    h = info["header"]
    return {"op": "decrypt", "alg": f"{h['alg']} + {h['kem']}", "key_bits": 256, "signature": info["signature"],
            "in": in_path, "out": out_path or "<stdout>", "in_bytes": len(blob), "out_bytes": len(pt),
            "ms_crypto": ms, "plaintext": pt}
