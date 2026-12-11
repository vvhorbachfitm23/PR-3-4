import os
import secrets

import pytest

from cryptosuite import asymmetric as asym
from cryptosuite import errors_demo, hybrid
from cryptosuite import symmetric as sym
from cryptosuite.errors import (IntegrityError, KeyFormatError, KeyPolicyError, RecipientMismatchError,
                                SignatureError, WrongPasswordError)
from cryptosuite.keystore import KeyStore


@pytest.fixture(autouse=True)
def _tmp_logs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize("mode", sym.MODES)
@pytest.mark.parametrize("bits", [128, 192, 256])
def test_sym_roundtrip_and_tamper(mode, bits):
    if mode == "CHACHA20" and bits != 256:
        pytest.skip()
    key = secrets.token_bytes(bits // 8)
    for data in (b"", b"a", os.urandom(100_003)):
        blob = sym.encrypt(data, key, mode)
        assert sym.decrypt(blob, key)[0] == data
    bad = bytearray(sym.encrypt(b"secret data", key, mode))
    bad[-1] ^= 1
    with pytest.raises(IntegrityError):
        sym.decrypt(bytes(bad), key)


def test_salt_and_nonce_unique():
    key = secrets.token_bytes(32)
    hs = [sym.parse_header(sym.encrypt(b"x", key))[0] for _ in range(200)]
    assert len({h["salt"] for h in hs}) == 200 and len({h["nonce"] for h in hs}) == 200


def test_same_plaintext_different_ciphertext():
    key = secrets.token_bytes(32)
    assert sym.encrypt(b"same", key) != sym.encrypt(b"same", key)


def test_bad_b64_key():
    with pytest.raises(KeyFormatError):
        sym.key_from_b64("!!!")


def test_keystore_rotation_and_revoke(tmp_path):
    p = str(tmp_path / "ks.json")
    ks = KeyStore.create("password123", p, scrypt_n=2 ** 14)
    m1, k1 = ks.key_for_encryption("docs")
    blob = sym.encrypt(b"old data", k1, "GCM", m1.key_id)
    m2, k2 = ks.rotate("docs")
    assert m1.key_id != m2.key_id and k1 != k2
    ks2 = KeyStore.open("password123", p)
    statuses = {m.key_id: m.status for m in ks2.list_keys()}
    assert statuses[m1.key_id] == "retired" and statuses[m2.key_id] == "active"
    # старі дані розшифровуються retired-ключем
    assert sym.decrypt(blob, lambda kid: ks2.key_for_decryption(kid)[1])[0] == b"old data"
    ks2.revoke(m1.key_id)
    with pytest.raises(KeyPolicyError):
        ks2.key_for_decryption(m1.key_id)
    with pytest.raises(WrongPasswordError):
        KeyStore.open("wrong-pass", p)
    # у файлі немає сирих ключів
    raw = open(p).read()
    assert k1.hex() not in raw and k2.hex() not in raw


def test_keystore_auto_rotation_by_uses(tmp_path):
    ks = KeyStore.create("password123", str(tmp_path / "k.json"), max_uses=3, scrypt_n=2 ** 14)
    ids = [ks.key_for_encryption("a")[0].key_id for _ in range(6)]
    assert len(set(ids)) >= 2


def test_change_password(tmp_path):
    p = str(tmp_path / "k.json")
    ks = KeyStore.create("password123", p, scrypt_n=2 ** 14)
    m, k = ks.new_key("x")
    ks.change_password("newpassword456")
    assert KeyStore.open("newpassword456", p).key_for_decryption(m.key_id)[1] == k


@pytest.mark.parametrize("kind", asym.KEY_TYPES)
def test_asym_all_types(kind, tmp_path):
    priv = asym.generate(kind)
    asym.save_keypair(priv, str(tmp_path / "k.pem"), str(tmp_path / "k.pub"), "password1")
    priv2 = asym.load_private(str(tmp_path / "k.pem"), "password1")
    pub = asym.load_public(str(tmp_path / "k.pub"))
    info = asym.key_info(pub)
    assert asym.fingerprint(priv2) == info["fingerprint"]
    if info["can_sign"]:
        sig = asym.sign(priv2, b"msg")
        assert asym.verify(pub, b"msg", sig)
        with pytest.raises(SignatureError):
            asym.verify(pub, b"msg2", sig)
    if info["can_encrypt"]:
        assert asym.decrypt(priv2, asym.encrypt(pub, b"k" * 32)) == b"k" * 32
    with pytest.raises(WrongPasswordError):
        asym.load_private(str(tmp_path / "k.pem"), "badpassword")


def test_hybrid_signed():
    r, s, o = asym.generate("rsa-3072"), asym.generate("ec-p256"), asym.generate("rsa-2048")
    data = os.urandom(500_000)
    blob, _ = hybrid.encrypt(data, r.public_key(), signer_priv=s)
    pt, info = hybrid.decrypt(blob, r, s.public_key(), require_signature=True)
    assert pt == data and info["signature"] == "дійсний"
    with pytest.raises(RecipientMismatchError):
        hybrid.decrypt(blob, o)
    with pytest.raises(SignatureError):
        hybrid.decrypt(blob, r, o.public_key())


def test_errors_demo_all_ok():
    rows = errors_demo.run()
    assert all(r["ok"] for r in rows), [r for r in rows if not r["ok"]]
