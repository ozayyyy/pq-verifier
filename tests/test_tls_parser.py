"""Tests for ClientHello construction, ServerHello parsing, and verdicts."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dpqv.constants import kem_level_for_group, kem_level_for_kex_name
from dpqv.tls import build_client_hello, parse_server_hello
from dpqv.verdict import gate_passes, tls_verdict

GROUP_NAMES = {
    0x001D: "x25519",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}


def _synthetic_server_hello(group, cipher=0x1301):
    body = b"\x03\x03" + bytes(32)
    body += b"\x00"  # empty session id
    body += cipher.to_bytes(2, "big") + b"\x00"
    # key_share extension
    ks = b"\x00\x33" + (2 + 2 + 32).to_bytes(2, "big")
    ks += group.to_bytes(2, "big") + (32).to_bytes(2, "big") + bytes(32)
    # supported_versions extension
    sv = b"\x00\x2b" + (2).to_bytes(2, "big") + (0x0304).to_bytes(2, "big")
    exts = ks + sv
    body += len(exts).to_bytes(2, "big") + exts
    return body


class TestClientHello(unittest.TestCase):
    def test_offers_pq_group_first(self):
        record, _ = build_client_hello(
            "example.com", [0x11EC, 0x001D, 0x0017],
            {0x001D: bytes(32), 0x11EC: bytes(1216)})
        self.assertEqual(record[0], 0x16)
        # supported_groups extension must contain 0x11ec before 0x001d.
        self.assertIn(b"\x11\xec", record)
        pos_pq = record.find(b"\x11\xec")
        pos_x = record.find(b"\x00\x1d")
        self.assertLess(pos_pq, pos_x)
        # ML-DSA signature schemes are offered.
        self.assertIn(b"\x09\x05", record)
        # SNI carries the host.
        self.assertIn(b"example.com", record)

    def test_server_hello_parses_pq_group(self):
        parsed = parse_server_hello(_synthetic_server_hello(0x11EC))
        self.assertEqual(parsed["selected_group"], 0x11EC)
        self.assertEqual(parsed["selected_version"], 0x0304)
        self.assertFalse(parsed["is_hello_retry"])

    def test_server_hello_parses_classical_group(self):
        parsed = parse_server_hello(_synthetic_server_hello(0x001D))
        self.assertEqual(parsed["selected_group"], 0x001D)


class TestVerdict(unittest.TestCase):
    def _base(self, mixed=0x001D, pq_only=0x11EC, certs=None, verify=None):
        return {
            "host": "example.com", "port": 443,
            "mixed_selected_group": mixed,
            "mixed_selected_group_name": GROUP_NAMES.get(mixed),
            "mixed_hello_retry": False, "mixed_error": None,
            "pq_only_selected_group": pq_only,
            "pq_only_selected_group_name": GROUP_NAMES.get(pq_only) if pq_only else None,
            "pq_only_hello_retry": False, "pq_only_error": None,
            "certificates": certs or [{
                "signature_algorithm": "ecdsa-with-SHA256",
                "signature_algorithm_is_pq": False,
                "public_key_algorithm": "EC public key",
                "public_key_algorithm_is_pq": False,
            }],
            "certificate_verify_scheme": verify if verify is not None else 0x0403,
            "certificate_verify_scheme_name": "ecdsa_secp256r1_sha256",
            "finished_verified": True, "certificate_error": None,
        }

    def test_silent_fallback(self):
        v = tls_verdict(self._base(mixed=0x001D, pq_only=0x11EC))
        self.assertEqual(v["verdict"], "silent-fallback")
        self.assertTrue(v["pq_supported"])
        self.assertFalse(v["delivered_pq_kex"])

    def test_delivered_hybrid_kex_classical_auth(self):
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC))
        self.assertEqual(v["verdict"], "delivered-hybrid-key-exchange")
        self.assertIn("hybrid-kex-with-classical-auth", v["flags"])

    def test_classical_only(self):
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None))
        # pq_only probe with no group selected and no error: not supported.
        self.assertEqual(v["verdict"], "classical-only")

    def test_delivered_full_pq(self):
        certs = [{
            "signature_algorithm": "ML-DSA-65",
            "signature_algorithm_is_pq": True,
            "public_key_algorithm": "ML-DSA-65",
            "public_key_algorithm_is_pq": True,
        }]
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC,
                                   certs=certs, verify=0x0905))
        self.assertEqual(v["verdict"], "delivered-post-quantum")
        self.assertTrue(v["auth_pq"])

    def test_mldsa_leaf_on_classical_chain(self):
        certs = [
            {"signature_algorithm": "ML-DSA-65",
             "signature_algorithm_is_pq": True,
             "public_key_algorithm": "ML-DSA-65",
             "public_key_algorithm_is_pq": True},
            {"signature_algorithm": "sha256WithRSAEncryption",
             "signature_algorithm_is_pq": False,
             "public_key_algorithm": "RSA",
             "public_key_algorithm_is_pq": False},
        ]
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC,
                                   certs=certs, verify=0x0905))
        self.assertIn("post-quantum-leaf-on-classical-chain", v["flags"])

    def test_both_probes_failed_is_error(self):
        r = self._base()
        r["mixed_error"] = "connect failed"
        r["pq_only_error"] = "connect failed"
        v = tls_verdict(r)
        self.assertEqual(v["verdict"], "error")

    def test_kem_level_helpers(self):
        self.assertEqual(kem_level_for_group(0x11EC), "ML-KEM-768")
        self.assertEqual(kem_level_for_group(0x11ED), "ML-KEM-1024")
        self.assertEqual(kem_level_for_group(0x0200), "ML-KEM-512")
        self.assertIsNone(kem_level_for_group(0x001D))
        self.assertEqual(kem_level_for_kex_name("mlkem768x25519-sha256"),
                         "ML-KEM-768")
        self.assertEqual(kem_level_for_kex_name("mlkem1024x25519-sha256"),
                         "ML-KEM-1024")
        self.assertIsNone(kem_level_for_kex_name("curve25519-sha256"))

    def test_kem_level_768_below_strongest(self):
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC))
        self.assertEqual(v["kem_level"], "ML-KEM-768")
        self.assertIsNone(v["auth_level"])
        self.assertEqual(len(v["level_notes"]), 1)
        self.assertIn("ML-KEM-768 is below the strongest level, ML-KEM-1024",
                      v["level_notes"][0])

    def test_kem_level_1024_no_note(self):
        v = tls_verdict(self._base(mixed=0x11ED, pq_only=0x11EC))
        self.assertEqual(v["kem_level"], "ML-KEM-1024")
        self.assertEqual(v["level_notes"], [])

    def test_auth_level_65_below_strongest(self):
        certs = [{
            "signature_algorithm": "ML-DSA-65",
            "signature_algorithm_is_pq": True,
            "public_key_algorithm": "ML-DSA-65",
            "public_key_algorithm_is_pq": True,
        }]
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC,
                                   certs=certs, verify=0x0905))
        self.assertEqual(v["auth_level"], "ML-DSA-65")
        self.assertIn("ML-DSA-65 is below the strongest level, ML-DSA-87",
                      "; ".join(v["level_notes"]))

    def test_auth_level_87_no_auth_note(self):
        certs = [{
            "signature_algorithm": "ML-DSA-87",
            "signature_algorithm_is_pq": True,
            "public_key_algorithm": "ML-DSA-87",
            "public_key_algorithm_is_pq": True,
        }]
        v = tls_verdict(self._base(mixed=0x11ED, pq_only=0x11EC,
                                   certs=certs, verify=0x0906))
        self.assertEqual(v["auth_level"], "ML-DSA-87")
        self.assertEqual(v["level_notes"], [])

    def test_slhdsa_leaf_on_classical_chain(self):
        certs = [
            {"signature_algorithm": "SLH-DSA-SHA2-128s",
             "signature_algorithm_oid": "2.16.840.1.101.3.4.3.20",
             "signature_algorithm_is_pq": True,
             "public_key_algorithm": "SLH-DSA-SHA2-128s",
             "public_key_algorithm_oid": "2.16.840.1.101.3.4.3.20",
             "public_key_algorithm_is_pq": True},
            {"signature_algorithm": "sha256WithRSAEncryption",
             "signature_algorithm_is_pq": False,
             "public_key_algorithm": "RSA",
             "public_key_algorithm_is_pq": False},
        ]
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC,
                                   certs=certs, verify=0x0905))
        self.assertTrue(v["leaf_slh_dsa"])
        self.assertIn("slh-dsa-leaf-on-classical-chain", v["flags"])
        self.assertIn("hash-based, not lattice-based", "; ".join(v["notes"]))

    def _cert(self, subject, key="RSA", curve_oid="", curve="",
              is_ca=False, pq=False):
        return {
            "signature_algorithm": "sha256WithRSAEncryption",
            "signature_algorithm_is_pq": False,
            "public_key_algorithm": key,
            "public_key_algorithm_is_pq": pq,
            "public_key_curve_oid": curve_oid,
            "public_key_curve": curve,
            "is_ca": is_ca,
            "subject": subject,
        }

    def test_p256_ca_flagged(self):
        certs = [
            self._cert("CN=leaf.example"),
            self._cert("CN=Intermediate P-256 CA", key="EC public key",
                       curve_oid="1.2.840.10045.3.1.7",
                       curve="secp256r1", is_ca=True),
        ]
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None, certs=certs))
        self.assertIn("p256-ca-key", v["flags"])
        self.assertTrue(v["chrome_2027_blocked"])
        self.assertEqual(v["p256_ca_keys"],
                         [{"index": 1, "subject": "CN=Intermediate P-256 CA"}])
        self.assertIn("certificate 1 (CN=Intermediate P-256 CA)",
                      "; ".join(v["notes"]))
        self.assertIn("March 15, 2027", "; ".join(v["notes"]))
        self.assertIn("does not use P-256", "; ".join(v["notes"]))

    def test_p384_ca_not_flagged(self):
        certs = [
            self._cert("CN=leaf.example"),
            self._cert("CN=Intermediate P-384 CA", key="EC public key",
                       curve_oid="1.3.132.0.34",
                       curve="secp384r1", is_ca=True),
        ]
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None, certs=certs))
        self.assertNotIn("p256-ca-key", v["flags"])
        self.assertFalse(v["chrome_2027_blocked"])
        self.assertEqual(v["p256_ca_keys"], [])

    def test_rsa_ca_not_flagged(self):
        certs = [
            self._cert("CN=leaf.example"),
            self._cert("CN=Intermediate RSA CA", is_ca=True),
        ]
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None, certs=certs))
        self.assertNotIn("p256-ca-key", v["flags"])
        self.assertFalse(v["chrome_2027_blocked"])

    def test_p256_leaf_not_flagged(self):
        certs = [
            self._cert("CN=leaf.example", key="EC public key",
                       curve_oid="1.2.840.10045.3.1.7",
                       curve="secp256r1", is_ca=False),
            self._cert("CN=Intermediate RSA CA", is_ca=True),
        ]
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None, certs=certs))
        self.assertNotIn("p256-ca-key", v["flags"])
        self.assertFalse(v["chrome_2027_blocked"])

    def test_gate_no_p256_ca(self):
        flagged = [
            self._cert("CN=leaf.example"),
            self._cert("CN=Intermediate P-256 CA", key="EC public key",
                       curve_oid="1.2.840.10045.3.1.7",
                       curve="secp256r1", is_ca=True),
        ]
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None, certs=flagged))
        passed, reason = gate_passes(v, "no-p256-ca")
        self.assertFalse(passed)
        self.assertIn("P-256 CA key", reason)
        clean = [
            self._cert("CN=leaf.example"),
            self._cert("CN=Intermediate RSA CA", is_ca=True),
        ]
        v = tls_verdict(self._base(mixed=0x001D, pq_only=None, certs=clean))
        passed, reason = gate_passes(v, "no-p256-ca")
        self.assertTrue(passed)
        self.assertIn("no P-256 CA key", reason)

    def test_slhdsa_leaf_without_chain_is_not_flagged(self):
        certs = [{
            "signature_algorithm": "SLH-DSA-SHA2-128s",
            "signature_algorithm_oid": "2.16.840.1.101.3.4.3.20",
            "signature_algorithm_is_pq": True,
            "public_key_algorithm": "SLH-DSA-SHA2-128s",
            "public_key_algorithm_oid": "2.16.840.1.101.3.4.3.20",
            "public_key_algorithm_is_pq": True,
        }]
        v = tls_verdict(self._base(mixed=0x11EC, pq_only=0x11EC,
                                   certs=certs, verify=0x0905))
        self.assertTrue(v["leaf_slh_dsa"])
        self.assertNotIn("slh-dsa-leaf-on-classical-chain", v["flags"])


if __name__ == "__main__":
    unittest.main()
