"""Unit tests. Run:  python3 -m unittest discover -s tests -v"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cryptoutil as c  # noqa: E402

# Published test vectors (NIST FIPS 180-4 examples, RFC 4231, PBKDF2-HMAC-SHA256)
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA512_ABC = ("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")


def temp_file(data: bytes) -> str:
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(data)
    f.close()
    return f.name


class TestHashing(unittest.TestCase):
    def test_sha256_vectors(self):
        self.assertEqual(c.hash_bytes(b"abc", "sha256"), SHA256_ABC)
        self.assertEqual(c.hash_bytes(b"", "sha256"), SHA256_EMPTY)

    def test_sha512_vector(self):
        self.assertEqual(c.hash_bytes(b"abc", "sha512"), SHA512_ABC)

    def test_file_hash_matches_bytes(self):
        path = temp_file(b"abc")
        self.addCleanup(os.unlink, path)
        self.assertEqual(c.hash_file(path), SHA256_ABC)

    def test_multi_chunk_file(self):
        path = temp_file(b"a" * (c.CHUNK * 2 + 5))
        self.addCleanup(os.unlink, path)
        self.assertEqual(c.hash_file(path), c.hash_bytes(b"a" * (c.CHUNK * 2 + 5)))


class TestSaltAndPBKDF2(unittest.TestCase):
    def test_salts_unique_and_sized(self):
        a, b = c.generate_salt(16), c.generate_salt(16)
        self.assertNotEqual(a, b)
        self.assertEqual(len(a), 32)

    def test_short_salt_rejected(self):
        with self.assertRaises(ValueError):
            c.generate_salt(4)

    def test_pbkdf2_known_vector(self):
        self.assertEqual(c.derive_key("password", b"salt".hex(), 1, 32),
                         "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")

    def test_different_salt_different_key(self):
        self.assertNotEqual(c.derive_key("pw", "aa" * 16, 1000), c.derive_key("pw", "bb" * 16, 1000))

    def test_bad_iterations(self):
        with self.assertRaises(ValueError):
            c.derive_key("pw", "aa" * 16, 0)


class TestHMAC(unittest.TestCase):
    def test_rfc4231_case2(self):
        self.assertEqual(c.make_hmac("Jefe", b"what do ya want for nothing?"),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_tamper_detected(self):
        self.assertFalse(c.constant_time_equal(c.make_hmac("k", b"pay 100"), c.make_hmac("k", b"pay 900")))

    def test_wrong_key_detected(self):
        self.assertNotEqual(c.make_hmac("right", b"m"), c.make_hmac("wrong", b"m"))


class TestPasswordStorage(unittest.TestCase):
    def test_roundtrip(self):
        stored = c.hash_password("hunter2", iterations=1000)
        self.assertTrue(stored.startswith("pbkdf2_sha256$1000$"))
        self.assertTrue(c.check_password("hunter2", stored))
        self.assertFalse(c.check_password("hunter3", stored))

    def test_same_password_gets_different_records(self):
        self.assertNotEqual(c.hash_password("same", 1000), c.hash_password("same", 1000))

    def test_malformed_record(self):
        with self.assertRaises(ValueError):
            c.check_password("x", "not-a-valid-record")


class TestAvalanche(unittest.TestCase):
    def test_bit_difference_basics(self):
        self.assertEqual(c.bit_difference("ff", "00"), 8)
        self.assertEqual(c.bit_difference("ab", "ab"), 0)

    def test_one_char_change_flips_about_half(self):
        diff = c.bit_difference(c.hash_bytes(b"hello"), c.hash_bytes(b"hellp"))
        self.assertTrue(80 < diff < 176, diff)       # ~128 of 256 expected


class TestManifest(unittest.TestCase):
    def test_detects_modified_missing_new(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sub"))
            for rel, data in (("a.txt", b"one"), ("sub/b.txt", b"two"), ("keep.txt", b"same")):
                with open(os.path.join(d, rel), "wb") as f:
                    f.write(data)
            before = c.build_manifest(d)
            with open(os.path.join(d, "a.txt"), "wb") as f:
                f.write(b"CHANGED")
            os.remove(os.path.join(d, "sub", "b.txt"))
            with open(os.path.join(d, "c.txt"), "wb") as f:
                f.write(b"brand new")
            result = c.compare_manifest(before, c.build_manifest(d))
            self.assertEqual(result["modified"], ["a.txt"])
            self.assertEqual(result["missing"], ["sub/b.txt"])
            self.assertEqual(result["new"], ["c.txt"])
            self.assertEqual(result["ok"], ["keep.txt"])

    def test_write_and_read_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            entries = {"x.txt": SHA256_ABC, "dir/y.txt": SHA256_EMPTY}
            path = os.path.join(d, "m.sha256")
            c.write_manifest(entries, path)
            self.assertEqual(c.read_manifest(path), entries)


class TestCLI(unittest.TestCase):
    def test_verify_match_and_mismatch(self):
        path = temp_file(b"abc")
        self.addCleanup(os.unlink, path)
        self.assertEqual(c.main(["verify", "--file", path, "--checksum", SHA256_ABC]), 0)
        self.assertEqual(c.main(["verify", "--file", path, "--checksum", "0" * 64]), 1)

    def test_missing_file_is_graceful(self):
        self.assertEqual(c.main(["hash", "--file", "/nonexistent/x"]), 2)

    def test_hmac_verify_exit_codes(self):
        tag = c.make_hmac("k", b"msg")
        self.assertEqual(c.main(["hmac", "--key", "k", "--text", "msg", "--verify", tag]), 0)
        self.assertEqual(c.main(["hmac", "--key", "k", "--text", "msg2", "--verify", tag]), 1)

    def test_check_password_exit_codes(self):
        stored = c.hash_password("pw", 1000)
        self.assertEqual(c.main(["check-password", "--password", "pw", "--stored", stored]), 0)
        self.assertEqual(c.main(["check-password", "--password", "no", "--stored", stored]), 1)

    def test_manifest_cli_flow(self):
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "proj")
            os.makedirs(proj)
            with open(os.path.join(proj, "f.txt"), "w") as f:
                f.write("data")
            m = os.path.join(d, "m.sha256")
            self.assertEqual(c.main(["manifest", "--dir", proj, "--out", m]), 0)
            self.assertEqual(c.main(["check-manifest", "--dir", proj, "--manifest", m]), 0)
            with open(os.path.join(proj, "f.txt"), "w") as f:
                f.write("tampered")
            self.assertEqual(c.main(["check-manifest", "--dir", proj, "--manifest", m]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
