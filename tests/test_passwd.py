import pytest
from cryptography.exceptions import InvalidTag

from pwmanager.vault import (
    create_vault, unlock_vault, save_entries, change_master_password,
)


def make_vault_with_entry(tmp_path, password="old password"):
    path = tmp_path / "test.vault"
    create_vault(path, password)
    vault_key, entries = unlock_vault(path, password)
    entries.append({"site": "example.com", "username": "alice", "password": "pw123", "notes": ""})
    save_entries(path, vault_key, entries)
    return path, vault_key, entries


def test_new_password_unlocks_and_keeps_entries(tmp_path):
    path, _, entries = make_vault_with_entry(tmp_path)
    change_master_password(path, "old password", "new password")
    _, reloaded = unlock_vault(path, "new password")
    assert reloaded == entries


def test_old_password_no_longer_works(tmp_path):
    path, _, _ = make_vault_with_entry(tmp_path)
    change_master_password(path, "old password", "new password")
    with pytest.raises(InvalidTag):
        unlock_vault(path, "old password")


def test_wrong_old_password_rejected_and_vault_unchanged(tmp_path):
    path, _, entries = make_vault_with_entry(tmp_path)
    with pytest.raises(InvalidTag):
        change_master_password(path, "not the password", "new password")
    _, reloaded = unlock_vault(path, "old password")
    assert reloaded == entries


def test_vault_key_is_preserved_and_salt_changes(tmp_path):
    import json
    path, vault_key, _ = make_vault_with_entry(tmp_path)
    old_salt = json.loads(path.read_text())["kdf"]["salt"]
    change_master_password(path, "old password", "new password")
    new_key, _ = unlock_vault(path, "new password")
    assert new_key == vault_key
    assert json.loads(path.read_text())["kdf"]["salt"] != old_salt