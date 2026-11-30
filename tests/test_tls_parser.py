"""Tests for ClientHello construction, ServerHello parsing, and verdicts."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dpqv.tls import build_client_hello, parse_server_hello
from dpqv.verdict import tls_verdict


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
            "mixed_selected_group_name": "x25519" if mixed == 0x001D else "X25519MLKEM768",
            "mixed_hello_retry": False, "mixed_error": None,
            "pq_only_selected_group": pq_only,
            "pq_only_selected_group_name": "X25519MLKEM768" if pq_only == 0x11EC else None,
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


if __name__ == "__main__":
    unittest.main()
