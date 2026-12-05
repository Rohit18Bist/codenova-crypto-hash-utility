# Code Walkthrough (for beginners)

This page explains `cryptoutil.py` from scratch. You do not need to know cryptography first.

## 1. The big ideas in plain English

| Word | Simple meaning | Everyday example |
|---|---|---|
| **Hash** | A one-way "fingerprint" of data. Same input always gives the same fingerprint; you cannot turn it back into the input. | A fingerprint identifies a person but cannot rebuild them. |
| **Digest** | The output of a hash, usually shown as hex text (`ba7816bf...`). | The fingerprint itself. |
| **SHA-256 / SHA-512** | Two standard hash functions. They give 256-bit / 512-bit fingerprints. | Two types of fingerprint scanner. |
| **Collision** | Two different inputs with the same hash. Good hashes make this practically impossible. | Two people with identical fingerprints. |
| **Salt** | Random extra data added before hashing a password so equal passwords get different hashes. | Adding a random sticker to every key before photographing it. |
| **PBKDF2** | Hashes a password thousands of times so guessing is slow. | Making every lock-pick attempt take 10 minutes. |
| **HMAC** | A hash that also needs a secret key. Proves who made the message and that it was not changed. | A wax seal only you can make. |
| **Checksum** | A published hash you compare against to detect corruption. | The weight printed on a parcel. |

## 2. Project layout

```
crypto-hash-utility/
├── cryptoutil.py            # the whole tool
├── tests/test_cryptoutil.py # automatic checks
├── demo.sh                  # runs every feature (for screenshots)
├── docs/CODE_WALKTHROUGH.md # this file
├── .github/workflows/       # runs tests automatically on GitHub
├── README.md  LICENSE  .gitignore
```

## 3. Walking through `cryptoutil.py`

### Imports
```python
import hashlib   # SHA-256, SHA-512, PBKDF2
import hmac      # HMAC and safe comparison
import secrets   # secure random numbers
import argparse  # reads commands typed in the terminal
import getpass   # asks for a password without showing it
```
All of these ship with Python, so there is nothing to install.

### Constants
`DEFAULT_ITERATIONS = 600_000` is how many times PBKDF2 repeats. OWASP recommends at least this many for PBKDF2 with SHA-256. The underscore is just Python's way to write big numbers readably.

### `hash_bytes` and `hash_file`
```python
hashlib.new(algo, data).hexdigest()
```
`hashlib.new("sha256", b"abc")` creates the hash and `.hexdigest()` returns it as text. For files we read 1 MiB at a time (`CHUNK`) and keep feeding the hash with `h.update(chunk)`. That way a 5 GB file does not fill your memory.

### `generate_salt`
Uses `secrets.token_hex(n)`. It pulls randomness from the operating system's secure generator. Python's normal `random` module is predictable and must **never** be used for security.

### `derive_key` (PBKDF2)
Turns `password + salt` into a key by repeating HMAC `iterations` times. We refuse `iterations < 1` and convert the hex salt to bytes with `bytes.fromhex`.

### `make_hmac`
`hmac.new(key, message, "sha256")` mixes the secret key with the message. Change the key *or* one letter of the message and the tag changes completely.

### `constant_time_equal`
Normal `==` stops at the first different character, so an attacker could measure tiny time differences and learn how many characters were right (a **timing attack**). `hmac.compare_digest` always takes the same time. We also lower-case and strip spaces so `ABC` and `abc ` still match.

### `hash_password` / `check_password`
This is how real systems store passwords. We never store the password. We store one line:
```
pbkdf2_sha256$600000$<salt>$<derived key>
```
It holds everything needed to check a login later: the method, the iteration count, the salt, and the result. To check a login, `check_password` splits the line on `$`, redoes the calculation with the typed password, and compares.

### `bit_difference` (avalanche demo)
`int(a,16) ^ int(b,16)` is XOR: it gives 1 in every bit position where the two hashes differ. `bin(...).count("1")` counts those ones. For a good hash about 50% of bits differ even when you change a single letter. This is the **avalanche effect**.

### Manifest functions (folder integrity)
- `build_manifest` walks a folder (`os.walk`) and hashes every file.
- `write_manifest` saves lines like `<hash>  path/to/file`, the same format as the Linux `sha256sum` tool.
- `compare_manifest` sorts files into **ok / modified / missing / new**.

This is the idea behind tools that detect tampering with important files.

### Command functions (`cmd_...`)
Each terminal command has one small function that calls the core functions above and prints the result. Commands that can fail return an **exit code**: `0` means success, `1` means a check failed (wrong HMAC, hash mismatch), `2` means a usage error such as a missing file. Scripts can use these codes.

### `build_parser` (argparse)
`argparse` reads what you typed. `add_subparsers` creates commands (`hash`, `salt`, ...). `add_argument("--algo", choices=...)` defines options and gives you `--help` for free. `set_defaults(func=cmd_hash)` links each command to its function.

### `main`
Parses the arguments, runs the right function, and catches `OSError`/`ValueError` so users see a friendly `error: ...` instead of a scary traceback.

### `if __name__ == "__main__":`
Means "run `main()` only when this file is executed directly, not when it is imported by the tests."

## 4. The tests
`tests/test_cryptoutil.py` uses Python's built-in `unittest`. Each `test_...` function calls our code and uses `assertEqual` to compare with a known right answer.

- **Known test vectors** are answers published by standards bodies (NIST for SHA, RFC 4231 for HMAC). If our output matches them, the implementation is correct.
- **Negative tests** prove failures are detected: a tampered message, a wrong password, a modified file.

Run them with `python3 -m unittest discover -s tests -v`.

## 5. Security decisions worth explaining in an interview
1. **`secrets`, not `random`**, for salts.
2. **Unique salt per password**, stored with the hash.
3. **High iteration count** (600,000) and it is stored so it can be raised later.
4. **Constant-time comparison** to prevent timing attacks.
5. **Password asked via `getpass`** so it does not end up in shell history.
6. **Files streamed in chunks** so large files are safe.
7. **No MD5/SHA-1**, which are broken for security.

## 6. Limits (be honest about these)
PBKDF2 is NIST-approved but newer password hashes (Argon2, scrypt, bcrypt) resist GPU cracking better. This tool is for learning and demonstrations; for a real production app, use a maintained library for your framework.
