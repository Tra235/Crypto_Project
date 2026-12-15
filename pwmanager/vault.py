import base64
import json
import os

from pwmanager import crypto

VAULT_VERSION = 1


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _header_aad(version: int, kdf: dict) -> bytes:
    """Canonical bytes of the header. Used as AAD so tampering is detected."""
    header = {"version": version, "kdf": kdf}
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _write_atomic(path, vault: dict) -> None:
    """Write to a temp file first, then replace, so a crash can't corrupt the vault."""
    tmp_path = str(path) + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(vault, f, indent=2)
    os.replace(tmp_path, path)


def _read(path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def create_vault(path, master_password: str) -> None:
    """Create a new empty vault file protected by the master password."""
    if os.path.exists(path):
        raise FileExistsError(f"Vault already exists: {path}")

    salt = crypto.generate_salt()
    kdf = {
        "algorithm": "argon2id",
        "salt": _b64e(salt),
        "time_cost": crypto.TIME_COST,
        "memory_cost": crypto.MEMORY_COST,
        "parallelism": crypto.PARALLELISM,
    }
    aad = _header_aad(VAULT_VERSION, kdf)

    kek = crypto.derive_key(master_password, salt)
    vault_key = crypto.generate_vault_key()
    wrap_nonce, wrapped = crypto.wrap_key(kek, vault_key, aad)
    data_nonce, data_ct = crypto.encrypt(vault_key, json.dumps([]).encode("utf-8"), aad)

    vault = {
        "version": VAULT_VERSION,
        "kdf": kdf,
        "wrapped_key": {"nonce": _b64e(wrap_nonce), "ciphertext": _b64e(wrapped)},
        "data": {"nonce": _b64e(data_nonce), "ciphertext": _b64e(data_ct)},
    }
    _write_atomic(path, vault)


def unlock_vault(path, master_password: str) -> tuple[bytes, list]:
    """Unlock a vault. Returns (vault_key, entries).

    Raises cryptography.exceptions.InvalidTag if the password is wrong
    or the file was modified.
    """
    vault = _read(path)
    kdf = vault["kdf"]
    aad = _header_aad(vault["version"], kdf)

    kek = crypto.derive_key(
        master_password,
        _b64d(kdf["salt"]),
        time_cost=kdf["time_cost"],
        memory_cost=kdf["memory_cost"],
        parallelism=kdf["parallelism"],
    )
    vault_key = crypto.unwrap_key(
        kek,
        _b64d(vault["wrapped_key"]["nonce"]),
        _b64d(vault["wrapped_key"]["ciphertext"]),
        aad,
    )
    plaintext = crypto.decrypt(
        vault_key,
        _b64d(vault["data"]["nonce"]),
        _b64d(vault["data"]["ciphertext"]),
        aad,
    )
    return vault_key, json.loads(plaintext.decode("utf-8"))


def save_entries(path, vault_key: bytes, entries: list) -> None:
    """Re-encrypt the entries with a fresh nonce and save the vault."""
    vault = _read(path)
    aad = _header_aad(vault["version"], vault["kdf"])
    nonce, ct = crypto.encrypt(vault_key, json.dumps(entries).encode("utf-8"), aad)
    vault["data"] = {"nonce": _b64e(nonce), "ciphertext": _b64e(ct)}
    _write_atomic(path, vault)

def change_master_password(path, old_password: str, new_password: str) -> None:
    """Re-wrap the vault key under a new master password and a new salt.

    Raises cryptography.exceptions.InvalidTag if old_password is wrong.
    """
    vault_key, entries = unlock_vault(path, old_password)
    vault = _read(path)

    new_salt = crypto.generate_salt()
    kdf = {
        "algorithm": "argon2id",
        "salt": _b64e(new_salt),
        "time_cost": crypto.TIME_COST,
        "memory_cost": crypto.MEMORY_COST,
        "parallelism": crypto.PARALLELISM,
    }
    aad = _header_aad(vault["version"], kdf)

    new_kek = crypto.derive_key(new_password, new_salt)
    wrap_nonce, wrapped = crypto.wrap_key(new_kek, vault_key, aad)
    data_nonce, data_ct = crypto.encrypt(vault_key, json.dumps(entries).encode("utf-8"), aad)

    vault["kdf"] = kdf
    vault["wrapped_key"] = {"nonce": _b64e(wrap_nonce), "ciphertext": _b64e(wrapped)}
    vault["data"] = {"nonce": _b64e(data_nonce), "ciphertext": _b64e(data_ct)}
    _write_atomic(path, vault)