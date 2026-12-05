# 🔐 CryptoUtil: Cryptographic Hash & Key Derivation Toolkit

![tests](https://github.com/<your-username>/codenova-crypto-hash-utility/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

A command-line tool that **demonstrates and explains** how secure hashing, salting, key derivation, HMAC and file-integrity checking work. Built for the **CodeNova Cybersecurity Internship, Batch 02, Task 1**.

**Author:** `<Your Name>` · **Stack:** Python 3.9+ standard library only (`hashlib`, `hmac`, `secrets`, `argparse`) · **Cost:** free, zero dependencies

## ✨ Features
| Required by the task | Command |
|---|---|
| SHA-256 / SHA-512 for text and files | `hash` |
| Secure salt generation (`secrets`) | `salt` |
| PBKDF2 with configurable salt & iterations | `pbkdf2` |
| HMAC generate & verify | `hmac` |
| Compare a file against a known checksum | `verify` |

| Extra features beyond the brief | Command |
|---|---|
| Storable salted password records (`pbkdf2_sha256$iter$salt$key`) | `hash-password`, `check-password` |
| **Avalanche effect** demo (1 letter changes ~50% of bits) | `avalanche` |
| **Benchmark**: why more iterations slow attackers | `benchmark` |
| **Folder integrity manifest** (detects modified / missing / new files) | `manifest`, `check-manifest` |
| Private password prompt (`getpass`), constant-time comparison, coloured output | built in |
| 24 unit tests, GitHub Actions CI on Python 3.9–3.12 | `tests/` |

## 🚀 Setup
```bash
git clone https://github.com/<your-username>/codenova-crypto-hash-utility.git
cd codenova-crypto-hash-utility
python3 cryptoutil.py --help
```
No `pip install` needed.

## 📖 Usage
```bash
python3 cryptoutil.py hash --text "abc"
python3 cryptoutil.py hash --file report.pdf --algo sha512
python3 cryptoutil.py salt --bytes 16
python3 cryptoutil.py pbkdf2 --iterations 600000          # asks for the password privately
python3 cryptoutil.py hmac --key sharedsecret --text "pay 100"
python3 cryptoutil.py hmac --key sharedsecret --text "pay 100" --verify <tag>
python3 cryptoutil.py verify --file setup.iso --checksum <expected-sha256>
python3 cryptoutil.py hash-password
python3 cryptoutil.py check-password --stored "pbkdf2_sha256$600000$<salt>$<key>"
python3 cryptoutil.py avalanche --a hello --b hellp
python3 cryptoutil.py benchmark
python3 cryptoutil.py manifest --dir ./project --out project.sha256
python3 cryptoutil.py check-manifest --dir ./project --manifest project.sha256
```
Checks exit with code `0` on success and `1` on failure, so they work in scripts. Run `bash demo.sh` to see every feature in one go.

## 🧪 Tests
```bash
python3 -m unittest discover -s tests -v
```
Results are checked against published vectors: NIST SHA-256/SHA-512 (`"abc"`, empty string), RFC 4231 HMAC test case 2, and a PBKDF2-HMAC-SHA256 vector. Negative tests prove tampering, wrong passwords and modified files are detected.

## 🧠 Concepts explained
**Collision resistance.** A secure hash makes it computationally infeasible to find two different inputs with the same digest. SHA-256 and SHA-512 have no known practical collisions, while MD5 and SHA-1 are broken for security use. So a matching digest is strong evidence a file is unchanged.

**Avalanche effect.** Changing one character flips about half of the output bits (`avalanche` command), so similar inputs give unrelated-looking hashes.

**Salting.** A random, non-secret value added to each password before hashing. It makes identical passwords hash differently, defeats precomputed rainbow tables, and forces attackers to crack each password separately. Salts must be unique and come from a CSPRNG, hence `secrets` and not `random`.

**Key stretching (PBKDF2).** Plain SHA-256 is fast, which helps attackers. PBKDF2 repeats HMAC many times to make every guess costly; the `benchmark` command shows the cost on your machine. Default: 600,000 iterations (OWASP guidance for PBKDF2-HMAC-SHA256). The salt and iteration count are stored with the key.

**HMAC.** A hash shows a file did not change by accident; an HMAC additionally proves the sender knew the shared secret.

**Constant-time comparison.** Digests are compared with `hmac.compare_digest` so response time cannot leak how many characters matched.

**Integrity verification.** Download sites publish checksums; `verify` and `check-manifest` compare them with your copy. A mismatch means corruption or tampering.

## 🗂️ Project structure
```
cryptoutil.py              main tool
tests/test_cryptoutil.py   24 unit tests
demo.sh                    runs every feature (used for screenshots)
docs/CODE_WALKTHROUGH.md   beginner-friendly explanation of the code
.github/workflows/         CI: tests on every push
```

## 📸 Screenshots
> Replace these with your own screenshots (see `demo.sh`).

| | |
|---|---|
| ![hash](screenshots/01-hash.png) | ![hmac](screenshots/02-hmac.png) |
| ![avalanche](screenshots/03-avalanche.png) | ![benchmark](screenshots/04-benchmark.png) |
| ![manifest](screenshots/05-manifest.png) | ![tests](screenshots/06-tests.png) |

## ⚠️ Limitations & ethics
- Educational tool. For production password storage prefer a maintained library using Argon2, scrypt or bcrypt (PBKDF2 is NIST-approved but less GPU-resistant).
- Passing secrets with `--key`/`--password` on the command line can be saved in shell history; for `pbkdf2`, `hash-password` and `check-password`, omit `--password` to be prompted privately.
- The tool only hashes and verifies data you give it. It does not crack hashes or attack any system.

## 🔭 Ideas for future work
Argon2/scrypt comparison, a password-strength estimator, signing manifests with HMAC, a small GUI.

## 📄 License
MIT, see `LICENSE`.
