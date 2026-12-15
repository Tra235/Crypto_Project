# Design Notes

## Day 1: Design Decisions

| Decision | Choice | Alternative rejected | Why |
|---|---|---|---|
| KDF | Argon2id (time=3, memory=64 MiB, parallelism=4) | PBKDF2 | Memory-hard, so it resists GPU brute force |
| Salt | 16 random bytes from os.urandom | Fixed salt | Unique per vault, defeats precomputed tables |
| Cipher | AES-256-GCM | AES-CBC | Authenticated: detects tampering and wrong keys |
| Nonce | 12 random bytes, new for every encryption | Counter or fixed nonce | Reusing a nonce with GCM breaks security |
| Key hierarchy | Password -> Argon2id -> KEK -> wraps random vault key | Use the derived key directly | Changing the master password only re-wraps one key |

## Tests passing (Day 1)
- Round trip: encrypt then decrypt returns the original
- Wrong key: raises InvalidTag
- Tampered ciphertext (1 bit flipped): raises InvalidTag
- Nonce is fresh each encryption
- AAD mismatch: raises InvalidTag

## Environment
- Python 3.14.3, cryptography 51.0.1, argon2-cffi 25.1.0, pytest 9.2.0