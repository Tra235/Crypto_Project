# Secure Password Manager

A command-line password manager built for a university Cryptography course. It stores credentials in a single encrypted vault file, protected by one master password, using Argon2id key derivation and AES-256-GCM authenticated encryption.

The focus of this project is correct application of cryptographic primitives, not UI polish: key derivation with salting, authenticated encryption, nonce management, and a key-wrapping hierarchy that decouples the master password from the data-encryption key.

## Features

- Encrypted vault protected by a single master password
- Argon2id key derivation (memory-hard, resists GPU brute force)
- AES-256-GCM authenticated encryption (confidentiality + tamper detection)
- Key wrapping: changing the master password only re-wraps a 32-byte key, not all stored data
- Cryptographically secure random password generator
- Clipboard copy with automatic clearing after 15 seconds
- 26 automated tests, including tamper-detection tests

## Security Design

| Decision | Choice |
|---|---|
| KDF | Argon2id (time_cost=3, memory_cost=64 MiB, parallelism=4) |
| Salt | 16 random bytes, unique per vault |
| Cipher | AES-256-GCM |
| Nonce | 12 random bytes, fresh for every encryption |
| Key hierarchy | Master password → Argon2id → KEK → wraps a random vault key |

See [`docs/threat_model.md`](docs/threat_model.md) for the full threat model and [`docs/notes.md`](docs/notes.md) for design decisions and rationale.

## Installation

Requires Python 3.9+.

```bash
git clone https://github.com/Tra235/Crypto_Project.git
cd Crypto_Project/pwmanager
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Mac/Linux
pip install -r requirements.txt
```

## Usage

```bash
# Create a new vault (asks for a master password)
python -m pwmanager init

# Add an entry (generate a random password)
python -m pwmanager add github.com -u alice -g

# Add an entry (type your own password)
python -m pwmanager add email.com -u alice@mail.com

# List all stored sites
python -m pwmanager list

# Retrieve an entry (copies the password to the clipboard)
python -m pwmanager get github.com

# Delete an entry
python -m pwmanager delete github.com

# Change the master password
python -m pwmanager passwd
```

By default, the vault is stored as `my.vault` in the current directory. Use `--vault path/to/file.vault` to choose a different location.

## Running the Tests

```bash
python -m pytest -v
```

26 tests cover key derivation, encryption, key wrapping, vault file operations, the master password change flow, and the password generator, including dedicated tamper-detection tests.

## Experiments

Two scripts in `experiments/` support the evaluation in the project report:

```bash
python -m experiments.benchmark_kdf          # KDF cost benchmark (Argon2id vs. PBKDF2)
python -m experiments.attack_weak_vault      # Weak-vs-strong vault brute-force demo
```

Results are saved to `docs/benchmark_results.csv`.

## Project Structure

```
pwmanager/
├── pwmanager/
│   ├── crypto.py       # KDF, AES-GCM, key wrapping
│   ├── vault.py        # vault file create/unlock/save, change-master-password
│   ├── cli.py          # command-line interface
│   ├── generator.py    # secure password generator
│   └── __main__.py     # entry point
├── tests/               # automated tests (pytest)
├── experiments/         # benchmark and attack demo scripts
└── docs/                # design notes, threat model, benchmark results
```

## Limitations

This is a course project, not production software. See the "Discussion and Limitations" section of the project report for details: Python cannot guarantee secure memory erasure, there is no rollback protection, and master password strength is only minimally enforced. See [`docs/threat_model.md`](docs/threat_model.md) for what is explicitly out of scope.

## Author

[Seng Sochetra] — [Cryptography], [Term 1/Year 3]