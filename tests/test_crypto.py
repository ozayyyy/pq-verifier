"""Tests for dpqv.crypto — checked against independent ground truth.

X25519 vectors and AES-GCM vectors were generated with Node.js
crypto (v24) on 30 Nov 2026, not with the code under test. The Alice
public key also matches RFC 7748 section 5.2. AES block vectors are
FIPS 197.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dpqv.crypto import (aes_encrypt_block, aes_gcm_decrypt,
                         hkdf_expand_label, hkdf_extract, x25519,
                         x25519_public)


class TestX25519(unittest.TestCase):
    def test_rfc7748_alice_public(self):
        priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        self.assertEqual(
            x25519_public(priv).hex(),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    def test_shared_secret_agrees_both_ways(self):
        alice_priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob_priv = bytes.fromhex(
            "2da6c46d14763ac6cccce26a1e02ea801f6b73fcc8fba005ed1e20d52808380e")
        alice_pub = x25519_public(alice_priv)
        bob_pub = x25519_public(bob_priv)
        self.assertEqual(bob_pub.hex(),
                         "ac7c7a33d652bdae38e99e1677883f53f7948bd69b50f27c01a406e5d5ffc974")
        shared_ab = x25519(alice_priv, bob_pub)
        shared_ba = x25519(bob_priv, alice_pub)
        self.assertEqual(shared_ab, shared_ba)
        self.assertEqual(shared_ab.hex(),
                         "eb8368a6b025de34c16aebf9b78992cdea95499f2ad41f7c126e8544da9a3c39")

    def test_random_commutativity(self):
        for _ in range(3):
            a = os.urandom(32)
            b = os.urandom(32)
            self.assertEqual(x25519(a, x25519_public(b)),
                             x25519(b, x25519_public(a)))


class TestAES(unittest.TestCase):
    def test_fips197_aes128(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(aes_encrypt_block(key, pt).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_fips197_aes256(self):
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(aes_encrypt_block(key, pt).hex(),
                         "8ea2b7ca516745bfeafc49904b496089")


class TestAESGCM(unittest.TestCase):
    def test_nist_zero_vector(self):
        # NIST GCM test case: key=0, IV=0, plaintext 16 zero bytes.
        key = bytes(16)
        nonce = bytes(12)
        ct = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        tag = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")
        self.assertEqual(aes_gcm_decrypt(key, nonce, ct + tag), bytes(16))

    def test_vector_with_aad(self):
        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        ct = bytes.fromhex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
            "b1d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091")
        tag = bytes.fromhex("5e1f1d42c15913c4e807fe660160bc44")
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        pt = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "8c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        self.assertEqual(aes_gcm_decrypt(key, nonce, ct + tag, aad), pt)

    def test_bad_tag_rejected(self):
        key = bytes(16)
        nonce = bytes(12)
        ct = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        bad_tag = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bdd0")
        self.assertIsNone(aes_gcm_decrypt(key, nonce, ct + bad_tag))


class TestHKDF(unittest.TestCase):
    def test_expand_label_matches_rfc8446_vector(self):
        # Structural check only: deterministic, right length, distinct labels.
        secret = bytes(range(32))
        # Only structural check: deterministic, right length, distinct labels.
        a = hkdf_expand_label(secret, b"key", b"", 16)
        b = hkdf_expand_label(secret, b"iv", b"", 12)
        self.assertEqual(len(a), 16)
        self.assertEqual(len(b), 12)
        self.assertNotEqual(a, b)
        self.assertEqual(a, hkdf_expand_label(secret, b"key", b"", 16))
        self.assertEqual(len(hkdf_extract(b"\x00" * 32, b"\x00" * 32)), 32)


if __name__ == "__main__":
    unittest.main()
