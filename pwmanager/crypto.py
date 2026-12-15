import os
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Argon2id cost parameters (stored in the vault file later)
TIME_COST = 3
MEMORY_COST = 65536   # in KiB, so 64 MiB
PARALLELISM = 4
KEY_LENGTH = 32       # 32 bytes = 256 bits
SALT_LENGTH = 16      # 16 bytes = 128 bits


def generate_salt() -> bytes:
    """Return a fresh random salt from the OS's secure random generator."""
    return os.urandom(SALT_LENGTH)


def derive_key(password: str, salt: bytes,
               time_cost: int = TIME_COST,
               memory_cost: int = MEMORY_COST,
               parallelism: int = PARALLELISM) -> bytes:
    """Turn a master password + salt into a 256-bit key using Argon2id."""
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=KEY_LENGTH,
        type=Type.ID,
    )
    
NONCE_LENGTH = 12     # 12 bytes is the standard size for GCM


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM. Returns (nonce, ciphertext).

    A fresh random nonce is generated on every call. Never reuse a nonce
    with the same key. The 16-byte authentication tag is appended to the
    ciphertext automatically.
    """
    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None) -> bytes:
    """Decrypt with AES-256-GCM.

    Raises cryptography.exceptions.InvalidTag if the key is wrong or if the
    nonce, ciphertext, or aad was modified.
    """
    return AESGCM(key).decrypt(nonce, ciphertext, aad)

VAULT_KEY_LENGTH = 32   # 256-bit random key that encrypts the actual data


def generate_vault_key() -> bytes:
    """Return a fresh random vault key."""
    return os.urandom(VAULT_KEY_LENGTH)


def wrap_key(kek: bytes, vault_key: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt the vault key with the KEK. Returns (nonce, wrapped_key)."""
    return encrypt(kek, vault_key, aad)


def unwrap_key(kek: bytes, nonce: bytes, wrapped_key: bytes, aad: bytes | None = None) -> bytes:
    """Decrypt the vault key. Raises InvalidTag if the KEK or aad is wrong."""
    return decrypt(kek, nonce, wrapped_key, aad)