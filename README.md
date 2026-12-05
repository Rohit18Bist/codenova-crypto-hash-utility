# 🔐 CryptoUtil: Cryptographic Hash & Key Derivation Toolkit

![Tests](https://github.com/Rohit18Bist/codenova-crypto-hash-utility/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

A command-line toolkit that demonstrates and explains secure hashing, salting, key derivation, HMAC authentication, and file-integrity checking.

Developed for the **CodeNova Cybersecurity Internship — Batch 02, Task 1**.

**Author:** Rohit18Bist  
**Language:** Python 3.9+  
**Dependencies:** Python standard library only  
**Cost:** Free — no paid APIs, services, or external packages required.

---

## ✨ Features

### Core features

| Requirement | Command |
|---|---|
| SHA-256 and SHA-512 hashing of text and files | `hash` |
| Cryptographically secure salt generation | `salt` |
| PBKDF2 key derivation with configurable iterations | `pbkdf2` |
| HMAC generation and verification | `hmac` |
| File checksum verification | `verify` |

### Additional features

| Feature | Command |
|---|---|
| Salted password hashing and verification | `hash-password`, `check-password` |
| Avalanche effect demonstration | `avalanche` |
| PBKDF2 performance benchmark | `benchmark` |
| Folder integrity manifest creation and checking | `manifest`, `check-manifest` |
| Private password prompts | Built in |
| Constant-time digest comparison | Built in |
| Automated unit tests and GitHub Actions CI | `tests/` |

---

## 🚀 Installation

### Requirements

- Python 3.9 or newer
- Git (for cloning the repository)

### Clone the repository

```bash
git clone https://github.com/Rohit18Bist/codenova-crypto-hash-utility.git
cd codenova-crypto-hash-utility
```

No additional package installation is required.

### Check that Python works

On Windows:

```powershell
py --version
```

On Linux or macOS:

```bash
python3 --version
```

---

## 📖 Usage

The following examples use the Windows Python launcher (`py`). On Linux or macOS, replace `py` with `python3`.

### 1. Hash text

```powershell
py cryptoutil.py hash --text "abc"
```

### 2. Hash a file using SHA-512

```powershell
py cryptoutil.py hash --file report.pdf --algo sha512
```

### 3. Generate a secure salt

```powershell
py cryptoutil.py salt --bytes 16
```

### 4. Derive a key using PBKDF2

```powershell
py cryptoutil.py pbkdf2 --iterations 600000
```

The tool prompts for the password privately.

### 5. Generate and verify an HMAC

```powershell
py cryptoutil.py hmac --key sharedsecret --text "pay 100"
```

To verify an existing HMAC tag:

```powershell
py cryptoutil.py hmac --key sharedsecret --text "pay 100" --verify "YOUR_TAG_HERE"
```

### 6. Verify a file checksum

Calculate a file's SHA-256 checksum:

```powershell
py cryptoutil.py hash --file sample.txt --algo sha256
```

Verify the file against a known checksum:

```powershell
py cryptoutil.py verify --file sample.txt --checksum "EXPECTED_SHA256_HERE" --algo sha256
```

Possible results:

- `MATCH` — The calculated checksum matches the expected checksum.
- `MISMATCH` — The file contents differ from those represented by the expected checksum.

This feature helps detect accidental file corruption or unexpected modifications.

### 7. Hash and verify passwords

```powershell
py cryptoutil.py hash-password
```

To check a password against a stored record:

```powershell
py cryptoutil.py check-password --stored 'YOUR_STORED_RECORD_HERE'
```

### 8. Demonstrate the avalanche effect

```powershell
py cryptoutil.py avalanche --a hello --b hellp
```

### 9. Run a PBKDF2 benchmark

```powershell
py cryptoutil.py benchmark
```

### 10. Create and check a folder integrity manifest

Create a manifest:

```powershell
py cryptoutil.py manifest --dir ./project --out project.sha256
```

Check the manifest:

```powershell
py cryptoutil.py check-manifest --dir ./project --manifest project.sha256
```

Run the following to see the available commands and options:

```powershell
py cryptoutil.py --help
```

**Note:** Replace example filenames, expected checksums, HMAC tags, and stored records with your own values. Avoid putting real passwords or sensitive keys directly in command-line arguments, because they may be saved in shell history or exposed to other processes.

---

## 🧪 Running the tests

Run all unit tests from the project directory:

```powershell
py -m unittest discover -s tests -v
```

The test suite contains **24 unit tests** covering the toolkit's functionality.

Tests include known reference vectors:

- NIST SHA-256 and SHA-512 test vectors.
- RFC 4231 HMAC test vector.
- PBKDF2-HMAC-SHA256 reference vector.
- Negative tests for incorrect passwords, tampered data, and modified files.
- Command-line interface tests.

### Continuous Integration

GitHub Actions automatically runs the test suite when code is pushed or a pull request is created.

The workflow tests the project against:

- Python 3.9
- Python 3.10
- Python 3.11
- Python 3.12

[View GitHub Actions test results](https://github.com/Rohit18Bist/codenova-crypto-hash-utility/actions)

---

## 🧠 Cryptographic concepts explained

### Collision resistance

A secure cryptographic hash function makes it computationally infeasible to find two different inputs that produce the same digest. SHA-256 and SHA-512 have no known practical collisions. MD5 and SHA-1 are no longer considered secure for collision-resistant applications.

### Avalanche effect

A small change in the input produces a large, unpredictable change in the hash output. The avalanche demonstration shows how changing one character can alter approximately half the output bits.

### Salting

A salt is a random, non-secret value added to a password before key derivation. Unique salts ensure that identical passwords do not produce identical stored password records and make precomputed rainbow-table attacks less useful.

CryptoUtil uses Python's `secrets` module to generate secure random salts.

### Key stretching — PBKDF2

A fast hash function alone is unsuitable for password storage. PBKDF2 repeatedly applies a pseudorandom function to make password guessing more computationally expensive.

The toolkit uses PBKDF2-HMAC-SHA256 and a default iteration count of 600,000.

The salt and iteration count are stored alongside the derived key.

### HMAC

HMAC provides message authentication using a shared secret key. Unlike a plain hash, it can help verify that a message was created by someone possessing the secret key and has not been modified.

### Constant-time comparison

The `hmac.compare_digest` function is used to reduce timing leakage when comparing authentication values.

### File integrity

Checksums can help detect accidental corruption or changes to files. However, an unsigned checksum or manifest does not prove who created it. An attacker who can replace both the files and the manifest may be able to conceal modifications.

---

## 🗂️ Project structure

```text
crypto-hash-utility/
│
├── cryptoutil.py
├── README.md
├── LICENSE
├── demo.sh
├── demo_output.txt
│
├── tests/
│   ├── __init__.py
│   └── test_cryptoutil.py
│
├── docs/
│   └── CODE_WALKTHROUGH.md
│
├── screenshots/
│   ├── 01-hash.png
│   ├── 02-hmac.png
│   ├── 03-avalanche.png
│   ├── 04-benchmark.png
│   ├── 05-manifest.png
│   ├── 06-tests.png
│   ├── 07-tests.png
│   ├── 08-checksum-match.png
│   └── 09-checksum-mismatch.png
│
└── .github/
    └── workflows/
        └── tests.yml
```

---

## 📸 Screenshots and demonstration

The following screenshots demonstrate the main features and test results of CryptoUtil.

### 1. SHA-256 and SHA-512 Hashing

![Hashing Demo](screenshots/01-hash.png)

### 2. HMAC Generation and Verification

![HMAC Demo](screenshots/02-hmac.png)

### 3. Avalanche Effect Demonstration

![Avalanche Effect](screenshots/03-avalanche.png)

### 4. PBKDF2 Benchmark

![PBKDF2 Benchmark](screenshots/04-benchmark.png)

### 5. Folder File Integrity Manifest

![File Integrity](screenshots/05-manifest.png)

### 6. Unit Tests — Part 1

![Unit Tests Part 1](screenshots/06-tests.png)

### 7. Unit Tests — Part 2

![Unit Tests Part 2](screenshots/07-tests.png)

### 8. File Checksum Verification — MATCH

![Checksum Match](screenshots/08-checksum-match.png)

The screenshot demonstrates successful verification when the actual file checksum matches the expected checksum.

### 9. File Checksum Verification — MISMATCH

![Checksum Mismatch](screenshots/09-checksum-mismatch.png)

The screenshot demonstrates modification detection when the file contents change and the actual checksum no longer matches the expected checksum.

### Demonstration script

The project also includes a demonstration script:

```bash
bash demo.sh
```

It runs examples of the toolkit's features and can be used to demonstrate the CLI functionality.

---

## ⚠️ Limitations and ethical use

- This project is designed for learning and demonstration.
- For production password storage, consider established password-hashing solutions such as Argon2id, scrypt, or bcrypt.
- PBKDF2 is a recognised password-based key derivation function, but it may be less resistant to GPU-based attacks than memory-hard alternatives.
- Passing secrets through command-line arguments may expose them through shell history or process listings. Use private prompts where supported.
- The folder integrity manifest is not digitally signed. It detects changes relative to the recorded checksums but does not independently authenticate the manifest.
- This tool only hashes and verifies data supplied by the user. It does not crack passwords, break encryption, or attack systems.

---

## 🔭 Future improvements

- Compare PBKDF2 with Argon2id and scrypt.
- Add password-strength estimation.
- Support HMAC-signed integrity manifests.
- Develop a graphical user interface.

---

## 📄 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
