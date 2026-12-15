import pytest

from pwmanager.generator import generate_password, LOWER, UPPER, DIGITS, SYMBOLS


def test_length():
    assert len(generate_password(24)) == 24


def test_has_every_character_type():
    for _ in range(50):
        pw = generate_password(12)
        assert any(c in LOWER for c in pw)
        assert any(c in UPPER for c in pw)
        assert any(c in DIGITS for c in pw)
        assert any(c in SYMBOLS for c in pw)


def test_no_symbols_option():
    for _ in range(50):
        pw = generate_password(16, use_symbols=False)
        assert not any(c in SYMBOLS for c in pw)


def test_passwords_are_different():
    assert len({generate_password(20) for _ in range(100)}) == 100


def test_too_short_rejected():
    with pytest.raises(ValueError):
        generate_password(2)