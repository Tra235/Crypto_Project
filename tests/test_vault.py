import base64
import json

import pytest
from cryptography.exceptions import InvalidTag

from pwmanager.vault import create_vault, unlock_vault, save_entries


def test_create_and_unlock_empty(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "master")
    vault_key, entries = unlock_vault(path, "master")
    assert entries == []
    assert len(vault_key) == 32


def test_wrong_password_fails(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "right")
    with pytest.raises(InvalidTag):
        unlock_vault(path, "wrong")


def test_save_and_reload(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "master")
    vault_key, entries = unlock_vault(path, "master")
    entries.append({"site": "example.com", "username": "alice", "password": "pw123"})
    save_entries(path, vault_key, entries)
    _, reloaded = unlock_vault(path, "master")
    assert reloaded == entries


def test_tampered_data_detected(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "master")
    vault = json.loads(path.read_text())
    ct = bytearray(base64.b64decode(vault["data"]["ciphertext"]))
    ct[0] ^= 1                                   # flip one bit
    vault["data"]["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    path.write_text(json.dumps(vault))
    with pytest.raises(InvalidTag):
        unlock_vault(path, "master")


def test_tampered_header_detected(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "master")
    vault = json.loads(path.read_text())
    vault["version"] = 2                         # header is bound as AAD
    path.write_text(json.dumps(vault))
    with pytest.raises(InvalidTag):
        unlock_vault(path, "master")


def test_file_contains_no_plaintext(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "master")
    vault_key, entries = unlock_vault(path, "master")
    entries.append({"site": "secret-site.com", "username": "bob", "password": "hunter2"})
    save_entries(path, vault_key, entries)
    raw = path.read_text()
    assert "secret-site.com" not in raw
    assert "hunter2" not in raw


def test_create_refuses_to_overwrite(tmp_path):
    path = tmp_path / "test.vault"
    create_vault(path, "master")
    with pytest.raises(FileExistsError):
        create_vault(path, "other")