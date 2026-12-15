import pytest
from cryptography.exceptions import InvalidTag

from pwmanager.crypto import (
    generate_salt, derive_key, generate_vault_key, wrap_key, unwrap_key,
)


def make_kek(password="master pass"):
    return derive_key(password, generate_salt())


def test_vault_keys_are_random_and_32_bytes():
    k1, k2 = generate_vault_key(), generate_vault_key()
    assert len(k1) == 32
    assert k1 != k2


def test_wrap_unwrap_roundtrip():
    kek = make_kek()
    vault_key = generate_vault_key()
    nonce, wrapped = wrap_key(kek, vault_key)
    assert unwrap_key(kek, nonce, wrapped) == vault_key


def test_wrong_master_password_fails():
    vault_key = generate_vault_key()
    nonce, wrapped = wrap_key(make_kek("right password"), vault_key)
    with pytest.raises(InvalidTag):
        unwrap_key(make_kek("wrong password"), nonce, wrapped)


def test_header_tampering_detected():
    kek = make_kek()
    vault_key = generate_vault_key()
    nonce, wrapped = wrap_key(kek, vault_key, aad=b"time_cost=3")
    with pytest.raises(InvalidTag):
        unwrap_key(kek, nonce, wrapped, aad=b"time_cost=1")