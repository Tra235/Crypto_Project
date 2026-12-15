import pytest
from cryptography.exceptions import InvalidTag

from pwmanager.crypto import generate_salt, derive_key, encrypt, decrypt


def make_key(password="correct horse"):
    return derive_key(password, generate_salt())


def test_roundtrip():
    key = make_key()
    nonce, ct = encrypt(key, b"my secret")
    assert decrypt(key, nonce, ct) == b"my secret"


def test_wrong_key_fails():
    nonce, ct = encrypt(make_key("password1"), b"my secret")
    with pytest.raises(InvalidTag):
        decrypt(make_key("password2"), nonce, ct)


def test_tampered_ciphertext_fails():
    key = make_key()
    nonce, ct = encrypt(key, b"my secret")
    tampered = bytearray(ct)
    tampered[0] ^= 1                      # flip one bit
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, bytes(tampered))


def test_nonce_is_fresh_each_time():
    key = make_key()
    nonce1, ct1 = encrypt(key, b"same message")
    nonce2, ct2 = encrypt(key, b"same message")
    assert nonce1 != nonce2
    assert ct1 != ct2


def test_aad_mismatch_fails():
    key = make_key()
    nonce, ct = encrypt(key, b"my secret", aad=b"header-v1")
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, ct, aad=b"header-v2")