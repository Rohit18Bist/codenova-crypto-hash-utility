#!/usr/bin/env python3
"""cryptoutil - an educational cryptography command-line toolkit.

What it does
    hash            SHA-256 / SHA-512 of a text string or a file
    salt            cryptographically secure random salt
    pbkdf2          derive a key from a password (key stretching)
    hmac            create / verify a message authentication code
    verify          compare a file's hash with a known checksum
    hash-password   create a safe, storable password record
    check-password  check a password against a stored record
    avalanche       show how a 1-character change flips ~50% of hash bits
    benchmark       show why more PBKDF2 iterations = slower attackers
    manifest        fingerprint every file in a folder
    check-manifest  detect modified / missing / new files in a folder

Only the Python standard library is used. Nothing here attacks anything.
"""
import argparse
import getpass
import hashlib
import hmac
import os
import secrets
import sys
import time

__version__ = "1.1.0"

ALGOS = ("sha256", "sha512")
CHUNK = 1024 * 1024               # read big files 1 MiB at a time
DEFAULT_ITERATIONS = 600_000      # OWASP-recommended minimum for PBKDF2-HMAC-SHA256
STORE_PREFIX = "pbkdf2_sha256"    # label used in stored password records
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


# ------------------------------------------------------------------ tiny colour helpers
def _paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def green(t): return _paint(t, "32;1")
def red(t): return _paint(t, "31;1")
def yellow(t): return _paint(t, "33;1")
def bold(t): return _paint(t, "1")


# ------------------------------------------------------------------ core functions
def hash_bytes(data: bytes, algo: str = "sha256") -> str:
    """Hash raw bytes and return the digest as a hex string."""
    return hashlib.new(algo, data).hexdigest()


def hash_file(path: str, algo: str = "sha256") -> str:
    """Hash a file without loading it all into memory (works for huge files)."""
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def generate_salt(nbytes: int = 16) -> str:
    """Random salt from the OS secure generator (`secrets`), as hex text."""
    if nbytes < 8:
        raise ValueError("salt should be at least 8 bytes")
    return secrets.token_hex(nbytes)


def derive_key(password: str, salt_hex: str, iterations: int = DEFAULT_ITERATIONS,
               dklen: int = 32, algo: str = "sha256") -> str:
    """PBKDF2: repeat HMAC `iterations` times so every password guess is slow."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    salt = bytes.fromhex(salt_hex)
    return hashlib.pbkdf2_hmac(algo, password.encode(), salt, iterations, dklen).hex()


def make_hmac(key: str, message: bytes, algo: str = "sha256") -> str:
    """HMAC tag: proves the message is unchanged AND came from someone with the key."""
    return hmac.new(key.encode(), message, algo).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    """Compare two digests in constant time, so timing leaks nothing."""
    return hmac.compare_digest(a.strip().lower().encode(), b.strip().lower().encode())


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    """Return a self-contained record:  pbkdf2_sha256$iterations$salt$key"""
    salt = generate_salt(16)
    key = derive_key(password, salt, iterations, 32, "sha256")
    return f"{STORE_PREFIX}${iterations}${salt}${key}"


def check_password(password: str, stored: str) -> bool:
    """Re-derive the key from the stored salt/iterations and compare."""
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != STORE_PREFIX:
        raise ValueError("stored record has an unrecognised format")
    _, iterations, salt, key = parts
    candidate = derive_key(password, salt, int(iterations), len(key) // 2, "sha256")
    return constant_time_equal(candidate, key)


def bit_difference(hex_a: str, hex_b: str) -> int:
    """How many bits differ between two equal-length hex digests."""
    return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")


# ------------------------------------------------------------------ manifest (folder integrity)
def build_manifest(directory: str, algo: str = "sha256", exclude=()) -> dict:
    """Map every file's relative path -> its hash."""
    skip = {os.path.abspath(p) for p in exclude}
    entries = {}
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__"))
        for name in sorted(files):
            full = os.path.join(root, name)
            if os.path.abspath(full) in skip:
                continue
            rel = os.path.relpath(full, directory).replace(os.sep, "/")
            entries[rel] = hash_file(full, algo)
    return entries


def write_manifest(entries: dict, path: str) -> None:
    """Save in the same layout as the Linux `sha256sum` tool: '<hash>  <path>'."""
    with open(path, "w", encoding="utf-8") as f:
        for rel, digest in sorted(entries.items()):
            f.write(f"{digest}  {rel}\n")


def read_manifest(path: str) -> dict:
    entries = {}
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            digest, sep, rel = line.partition("  ")
            if not sep or not rel:
                raise ValueError(f"bad manifest line {number}")
            entries[rel] = digest
    return entries


def compare_manifest(expected: dict, actual: dict) -> dict:
    return {
        "ok": sorted(p for p in expected if p in actual and constant_time_equal(expected[p], actual[p])),
        "modified": sorted(p for p in expected if p in actual and not constant_time_equal(expected[p], actual[p])),
        "missing": sorted(p for p in expected if p not in actual),
        "new": sorted(p for p in actual if p not in expected),
    }


# ------------------------------------------------------------------ CLI commands
def _get_password(args) -> str:
    """Use --password if given, otherwise ask privately (keeps it out of shell history)."""
    if args.password is not None:
        return args.password
    return getpass.getpass("Password (hidden): ")


def _read_input(args) -> bytes:
    if args.file:
        with open(args.file, "rb") as f:
            return f.read()
    return args.text.encode()


def cmd_hash(args):
    if args.file:
        digest, src = hash_file(args.file, args.algo), args.file
    else:
        digest, src = hash_bytes(args.text.encode(), args.algo), repr(args.text)
    print(f"{bold(args.algo.upper())} of {src}\n  {digest}")


def cmd_salt(args):
    print(f"Random salt ({args.bytes} bytes, hex):\n  {generate_salt(args.bytes)}")


def cmd_pbkdf2(args):
    salt = args.salt or generate_salt(16)
    key = derive_key(_get_password(args), salt, args.iterations, args.length, args.algo)
    print(bold(f"PBKDF2-HMAC-{args.algo.upper()}"))
    print(f"  salt (hex)  : {salt}{'  <- auto-generated, store it!' if not args.salt else ''}")
    print(f"  iterations  : {args.iterations:,}")
    print(f"  key length  : {args.length} bytes")
    print(f"  derived key : {key}")


def cmd_hmac(args):
    tag = make_hmac(args.key, _read_input(args), args.algo)
    if args.verify:
        if constant_time_equal(tag, args.verify):
            print(green("HMAC VALID") + ": message is authentic and unmodified.")
            return 0
        print(red("HMAC INVALID") + ": wrong key, or the message was tampered with.")
        return 1
    print(f"{bold('HMAC-' + args.algo.upper())}\n  {tag}")
    return 0


def cmd_verify(args):
    actual = hash_file(args.file, args.algo)
    print(f"File     : {args.file}\nExpected : {args.checksum.strip().lower()}\nActual   : {actual}")
    if constant_time_equal(actual, args.checksum):
        print(green("RESULT: MATCH") + " - file is intact.")
        return 0
    print(red("RESULT: MISMATCH") + " - file is corrupted or has been modified!")
    return 1


def cmd_hash_password(args):
    print(bold("Store this single line in your database:"))
    print(f"  {hash_password(_get_password(args), args.iterations)}")


def cmd_check_password(args):
    if check_password(_get_password(args), args.stored):
        print(green("PASSWORD CORRECT"))
        return 0
    print(red("PASSWORD INCORRECT"))
    return 1


def cmd_avalanche(args):
    ha, hb = hash_bytes(args.a.encode(), args.algo), hash_bytes(args.b.encode(), args.algo)
    total = len(ha) * 4
    diff = bit_difference(ha, hb)
    print(f"Input A: {args.a!r}\n  {ha}\nInput B: {args.b!r}\n  {hb}")
    print(f"\n{bold(str(diff))} of {total} bits differ ({diff / total:.1%}).")
    print("A good hash flips about half the bits for ANY tiny input change (the avalanche effect),")
    print("so you cannot guess how close one input is to another by looking at their hashes.")


def cmd_benchmark(args):
    salt = generate_salt(16)
    print(bold("PBKDF2-HMAC-SHA256 cost on THIS computer"))
    print(f"  {'iterations':>12} | {'time per guess':>15} | {'guesses/sec (1 core)':>21}")
    print("  " + "-" * 12 + "-+-" + "-" * 15 + "-+-" + "-" * 21)
    for n in args.iterations:
        start = time.perf_counter()
        derive_key("benchmark-password", salt, n)
        elapsed = time.perf_counter() - start
        print(f"  {n:>12,} | {elapsed * 1000:>12.1f} ms | {1 / elapsed if elapsed else float('inf'):>21,.0f}")
    print("\nMore iterations -> each password guess costs an attacker more time.")
    print("Pick the highest value your login server can tolerate (OWASP: >= 600,000 for SHA-256).")


def cmd_manifest(args):
    entries = build_manifest(args.dir, args.algo, exclude=[args.out])
    write_manifest(entries, args.out)
    print(f"Fingerprinted {len(entries)} file(s) with {args.algo.upper()} -> {args.out}")


def cmd_check_manifest(args):
    expected = read_manifest(args.manifest)
    algo = "sha512" if expected and len(next(iter(expected.values()))) == 128 else "sha256"
    result = compare_manifest(expected, build_manifest(args.dir, algo, exclude=[args.manifest]))
    for path in result["ok"]:
        print(f"  {green('OK      ')} {path}")
    for path in result["modified"]:
        print(f"  {red('MODIFIED')} {path}")
    for path in result["missing"]:
        print(f"  {red('MISSING ')} {path}")
    for path in result["new"]:
        print(f"  {yellow('NEW     ')} {path}")
    problems = len(result["modified"]) + len(result["missing"]) + len(result["new"])
    print(f"\n{len(result['ok'])} ok, {len(result['modified'])} modified, "
          f"{len(result['missing'])} missing, {len(result['new'])} new")
    if problems:
        print(red("INTEGRITY CHECK FAILED"))
        return 1
    print(green("INTEGRITY CHECK PASSED"))
    return 0


# ------------------------------------------------------------------ argument parsing
def build_parser():
    p = argparse.ArgumentParser(
        prog="cryptoutil",
        description="Educational cryptography toolkit: hashing, salts, PBKDF2, HMAC, "
                    "password storage and file integrity.",
        epilog="Examples:\n"
               "  cryptoutil.py hash --text hello\n"
               "  cryptoutil.py hash --file report.pdf --algo sha512\n"
               "  cryptoutil.py pbkdf2 --iterations 600000          (asks for password privately)\n"
               "  cryptoutil.py hash-password\n"
               "  cryptoutil.py avalanche --a hello --b hellp\n"
               "  cryptoutil.py benchmark\n"
               "  cryptoutil.py manifest --dir ./project --out project.sha256\n"
               "  cryptoutil.py check-manifest --dir ./project --manifest project.sha256",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"cryptoutil {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    def algo_opt(sp):
        sp.add_argument("--algo", choices=ALGOS, default="sha256", help="hash algorithm (default: sha256)")

    def source_opt(sp):
        g = sp.add_mutually_exclusive_group(required=True)
        g.add_argument("--text", help="text string to process")
        g.add_argument("--file", help="path of a file to process")

    def password_opt(sp):
        sp.add_argument("--password", help="password (omit to be asked privately - safer)")

    s = sub.add_parser("hash", help="hash a text string or file")
    source_opt(s); algo_opt(s); s.set_defaults(func=cmd_hash)

    s = sub.add_parser("salt", help="generate a secure random salt")
    s.add_argument("--bytes", type=int, default=16, help="salt length in bytes (default 16)")
    s.set_defaults(func=cmd_salt)

    s = sub.add_parser("pbkdf2", help="derive a key from a password with PBKDF2")
    password_opt(s)
    s.add_argument("--salt", help="salt as hex (auto-generated if omitted)")
    s.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help="default 600000")
    s.add_argument("--length", type=int, default=32, help="derived key size in bytes (default 32)")
    algo_opt(s); s.set_defaults(func=cmd_pbkdf2)

    s = sub.add_parser("hmac", help="generate or verify an HMAC tag")
    s.add_argument("--key", required=True, help="shared secret")
    source_opt(s); algo_opt(s)
    s.add_argument("--verify", metavar="TAG", help="check this tag instead of printing one")
    s.set_defaults(func=cmd_hmac)

    s = sub.add_parser("verify", help="compare a file's hash with a known checksum")
    s.add_argument("--file", required=True)
    s.add_argument("--checksum", required=True, help="expected hex digest")
    algo_opt(s); s.set_defaults(func=cmd_verify)

    s = sub.add_parser("hash-password", help="make a storable salted password record")
    password_opt(s)
    s.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    s.set_defaults(func=cmd_hash_password)

    s = sub.add_parser("check-password", help="check a password against a stored record")
    password_opt(s)
    s.add_argument("--stored", required=True, help="record made by hash-password")
    s.set_defaults(func=cmd_check_password)

    s = sub.add_parser("avalanche", help="demonstrate the avalanche effect")
    s.add_argument("--a", default="hello", help="first input (default: hello)")
    s.add_argument("--b", default="hellp", help="second input (default: hellp)")
    algo_opt(s); s.set_defaults(func=cmd_avalanche)

    s = sub.add_parser("benchmark", help="time PBKDF2 at different iteration counts")
    s.add_argument("--iterations", type=int, nargs="+", default=[1_000, 10_000, 100_000, 600_000])
    s.set_defaults(func=cmd_benchmark)

    s = sub.add_parser("manifest", help="fingerprint every file in a folder")
    s.add_argument("--dir", required=True)
    s.add_argument("--out", required=True, help="manifest file to write")
    algo_opt(s); s.set_defaults(func=cmd_manifest)

    s = sub.add_parser("check-manifest", help="check a folder against a manifest")
    s.add_argument("--dir", required=True)
    s.add_argument("--manifest", required=True)
    s.set_defaults(func=cmd_check_manifest)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except (OSError, ValueError) as err:       # friendly message instead of a traceback
        print(f"error: {err}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ncancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
