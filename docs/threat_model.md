# Threat Model

## 1. Assets (what we protect)
- Stored credentials (site, username, password, notes)
- The master password
- The vault key and the key derived from the master password
- The number and names of entries (metadata)

## 2. Attackers
| Attacker | Capability |
|---|---|
| A. Vault thief | Gets a copy of the vault file (stolen laptop, cloud backup leak) and has unlimited time offline |
| B. Tamperer | Can modify the vault file and hopes the user will not notice |
| C. Brute-forcer | Tries many guesses of the master password against the stolen file, possibly with GPUs |

## 3. Security goals
| Goal | How we meet it |
|---|---|
| Confidentiality: the vault file reveals nothing without the master password | AES-256-GCM, with a key protected by Argon2id |
| Integrity: any change to the file is detected | GCM authentication tag, plus the header bound as AAD |
| Slow down brute force | Argon2id with 64 MiB memory cost and a random salt per vault |
| Hide metadata | All entries are encrypted together as one blob |

## 4. Assumptions
- The user picks a reasonably strong master password.
- The operating system's random generator (os.urandom) is secure.
- The cryptography and argon2-cffi libraries are correct.
- The program is run on a machine the user controls.

## 5. Out of scope (not defended)
- Malware or a keylogger on the user's machine
- Memory scraping while the vault is unlocked
- Shoulder surfing and physical coercion
- Weak master passwords (we can only slow the attacker down, not stop them)
- Loss of the master password (there is no recovery in this version)

## 6. Known limitations
- Python cannot reliably erase secrets from memory.
- The file size reveals roughly how much data is stored.
- No protection against an attacker who replaces the whole vault with an older valid copy (rollback).