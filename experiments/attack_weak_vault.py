"""
Demonstrates why KDF cost parameters matter, by brute-forcing a vault
with weak settings and showing the same attack is impractical against
strong settings.

This only tries passwords from a small, known wordlist against vaults
WE created ourselves, to measure attack speed. It is not a general
password cracker.
"""
import json
import os
import time

from cryptography.exceptions import InvalidTag

from pwmanager import vault as v
from pwmanager import crypto

# A small, realistic "leaked password list" for the demo.
# The real master password is hidden among these.
WORDLIST = [
    "123456", "password", "qwerty", "letmein", "dragon",
    "monkey123", "football", "iloveyou", "admin123", "welcome1",
    "sunshine", "princess", "trustno1", "master01", "hunter2",
    "shadow99", "freedom1", "whatever", "cryptography", "purple-shoe-42",
]

REAL_PASSWORD = "purple-shoe-42"   # deliberately placed in the wordlist
WEAK_PATH = "weak_demo.vault"
STRONG_PATH = "strong_demo.vault"


def make_vault_with_cost(path, password, time_cost, memory_cost):
    """Build a vault by hand with custom Argon2id cost settings."""
    salt = crypto.generate_salt()
    kdf = {
        "algorithm": "argon2id",
        "salt": v._b64e(salt),
        "time_cost": time_cost,
        "memory_cost": memory_cost,
        "parallelism": crypto.PARALLELISM,
    }
    aad = v._header_aad(v.VAULT_VERSION, kdf)
    kek = crypto.derive_key(password, salt, time_cost, memory_cost, crypto.PARALLELISM)
    vault_key = crypto.generate_vault_key()
    wrap_nonce, wrapped = crypto.wrap_key(kek, vault_key, aad)
    data_nonce, data_ct = crypto.encrypt(vault_key, json.dumps([]).encode("utf-8"), aad)

    vault_dict = {
        "version": v.VAULT_VERSION,
        "kdf": kdf,
        "wrapped_key": {"nonce": v._b64e(wrap_nonce), "ciphertext": v._b64e(wrapped)},
        "data": {"nonce": v._b64e(data_nonce), "ciphertext": v._b64e(data_ct)},
    }
    v._write_atomic(path, vault_dict)


def time_attack(vault_path, candidates):
    """Try each candidate password. Return (found_password, seconds, tries)."""
    start = time.perf_counter()
    for i, candidate in enumerate(candidates, start=1):
        try:
            v.unlock_vault(vault_path, candidate)
            elapsed = time.perf_counter() - start
            return candidate, elapsed, i
        except InvalidTag:
            continue
    elapsed = time.perf_counter() - start
    return None, elapsed, len(candidates)


def main():
    for path in (WEAK_PATH, STRONG_PATH):
        if os.path.exists(path):
            os.remove(path)

    print("Creating a WEAK vault (Argon2id, time_cost=1, memory=8 MiB)...")
    make_vault_with_cost(WEAK_PATH, REAL_PASSWORD, time_cost=1, memory_cost=8192)

    print("Creating a STRONG vault (your real settings: time_cost=3, memory=64 MiB)...")
    make_vault_with_cost(STRONG_PATH, REAL_PASSWORD,
                          time_cost=crypto.TIME_COST, memory_cost=crypto.MEMORY_COST)

    print(f"\nWordlist size: {len(WORDLIST)} passwords")
    print(f"Real master password is hidden in the list: "
          f"{'yes' if REAL_PASSWORD in WORDLIST else 'no'}\n")

    print("Attacking the WEAK vault...")
    found, elapsed, tries = time_attack(WEAK_PATH, WORDLIST)
    rate_weak = tries / elapsed
    print(f"  Result: {'FOUND -> ' + found if found else 'not found'}")
    print(f"  Time:   {elapsed:.2f} s for {tries} guesses ({rate_weak:.1f} guesses/sec)\n")

    print("Attacking the STRONG vault (same wordlist)...")
    found, elapsed, tries = time_attack(STRONG_PATH, WORDLIST)
    rate_strong = tries / elapsed
    print(f"  Result: {'FOUND -> ' + found if found else 'not found'}")
    print(f"  Time:   {elapsed:.2f} s for {tries} guesses ({rate_strong:.1f} guesses/sec)\n")

    # Extrapolate to a realistic attacker wordlist (rockyou.txt has ~14 million entries)
    rockyou_size = 14_000_000
    weak_days = rockyou_size / rate_weak / 86400
    strong_days = rockyou_size / rate_strong / 86400
    print(f"Estimated time to try {rockyou_size:,} passwords (rockyou.txt-sized list):")
    print(f"  Weak vault:   {weak_days:.2f} days")
    print(f"  Strong vault: {strong_days:.2f} days "
          f"({strong_days / weak_days:.0f}x slower than the weak vault)")

    for path in (WEAK_PATH, STRONG_PATH):
        os.remove(path)


if __name__ == "__main__":
    main()