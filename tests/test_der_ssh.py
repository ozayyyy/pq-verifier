"""Tests for DER/certificate parsing and SSH KEXINIT parsing.

Certificate tests use real certificates generated with the system
OpenSSL (3.0) at test time, plus a synthetic ML-DSA case made by
replacing the signature OID in a real certificate — the ML-DSA-65 OID
and the sha256WithRSAEncryption OID have the same encoded length, so
the replacement keeps the DER valid.
"""

import os
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dpqv.constants import oid_is_pq, oid_is_slh_dsa
from dpqv.der import decode_oid, parse_certificate
from dpqv.ssh import build_kexinit, parse_kexinit, probe_ssh
from dpqv.verdict import ssh_verdict

RSA_SHA256_OID_DER = bytes.fromhex("2a864886f70d01010b")
MLDSA65_OID_DER = bytes.fromhex("608648016503040312")
SLHDSA128S_OID_DER = bytes.fromhex("608648016503040314")


def _make_cert(tmpdir, keytype="rsa", ca=True):
    cert = os.path.join(tmpdir, "cert.pem")
    key = os.path.join(tmpdir, "key.pem")
    if keytype == "rsa":
        cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048",
               "-keyout", key, "-out", cert, "-days", "2",
               "-nodes", "-subj", "/CN=test.example"]
    elif keytype == "ec384":
        cmd = ["openssl", "req", "-x509", "-newkey", "ec",
               "-pkeyopt", "ec_paramgen_curve:P-384",
               "-keyout", key, "-out", cert, "-days", "2",
               "-nodes", "-subj", "/CN=test.example"]
    else:
        cmd = ["openssl", "req", "-x509", "-newkey", "ec",
               "-pkeyopt", "ec_paramgen_curve:P-256",
               "-keyout", key, "-out", cert, "-days", "2",
               "-nodes", "-subj", "/CN=test.example"]
    if not ca:
        cmd += ["-addext", "basicConstraints=critical,CA:FALSE"]
    subprocess.run(cmd, check=True, capture_output=True)
    der = subprocess.run(["openssl", "x509", "-in", cert, "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return der, cert, key


class TestDer(unittest.TestCase):
    def test_decode_oid(self):
        self.assertEqual(decode_oid(bytes.fromhex("608648016503040312")),
                         "2.16.840.1.101.3.4.3.18")
        self.assertEqual(decode_oid(bytes.fromhex("2a864886f70d01010b")),
                         "1.2.840.113549.1.1.11")

    def test_oid_is_pq(self):
        self.assertTrue(oid_is_pq("2.16.840.1.101.3.4.3.18"))
        self.assertTrue(oid_is_pq("2.16.840.1.114027.80.8.1.5"))
        self.assertFalse(oid_is_pq("1.2.840.113549.1.1.11"))
        self.assertFalse(oid_is_pq("1.2.840.10045.4.3.2"))

    def test_parse_real_rsa_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "rsa")
            cert = parse_certificate(der)
            self.assertEqual(cert["signature_algorithm"], "sha256WithRSAEncryption")
            self.assertFalse(cert["signature_algorithm_is_pq"])
            self.assertEqual(cert["public_key_algorithm"], "RSA")
            self.assertIn("test.example", cert["subject"])

    def test_parse_real_ecdsa_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "ec")
            cert = parse_certificate(der)
            self.assertEqual(cert["signature_algorithm"], "ecdsa-with-SHA256")
            self.assertFalse(cert["signature_algorithm_is_pq"])

    def test_synthetic_mldsa_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "rsa")
            # Replace both occurrences of the signature OID (outer + TBS).
            self.assertEqual(der.count(RSA_SHA256_OID_DER), 2)
            patched = der.replace(RSA_SHA256_OID_DER, MLDSA65_OID_DER)
            cert = parse_certificate(patched)
            self.assertEqual(cert["signature_algorithm"], "ML-DSA-65")
            self.assertTrue(cert["signature_algorithm_is_pq"])
            # Public key is still RSA.
            self.assertEqual(cert["public_key_algorithm"], "RSA")

    def test_synthetic_slhdsa_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "rsa")
            # The SLH-DSA-SHA2-128s OID has the same encoded length as
            # the ML-DSA-65 OID, so the replacement keeps the DER valid.
            self.assertEqual(len(SLHDSA128S_OID_DER), len(MLDSA65_OID_DER))
            patched = der.replace(RSA_SHA256_OID_DER, SLHDSA128S_OID_DER)
            cert = parse_certificate(patched)
            self.assertEqual(cert["signature_algorithm"], "SLH-DSA-SHA2-128s")
            self.assertTrue(cert["signature_algorithm_is_pq"])
            self.assertTrue(oid_is_slh_dsa(cert["signature_algorithm_oid"]))
            self.assertEqual(cert["public_key_algorithm"], "RSA")

    def test_parse_p256_ca_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "ec")
            cert = parse_certificate(der)
            self.assertTrue(cert["is_ca"])
            self.assertEqual(cert["public_key_curve_oid"],
                             "1.2.840.10045.3.1.7")
            self.assertEqual(cert["public_key_curve"], "secp256r1")

    def test_parse_p384_ca_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "ec384")
            cert = parse_certificate(der)
            self.assertTrue(cert["is_ca"])
            self.assertEqual(cert["public_key_curve_oid"],
                             "1.3.132.0.34")
            self.assertEqual(cert["public_key_curve"], "secp384r1")

    def test_parse_rsa_ca_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "rsa")
            cert = parse_certificate(der)
            self.assertTrue(cert["is_ca"])
            self.assertEqual(cert["public_key_curve_oid"], "")
            self.assertEqual(cert["public_key_curve"], "")

    def test_parse_p256_leaf_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            der, _, _ = _make_cert(tmp, "ec", ca=False)
            cert = parse_certificate(der)
            self.assertFalse(cert["is_ca"])
            self.assertEqual(cert["public_key_curve"], "secp256r1")

    def test_oid_is_slh_dsa(self):
        self.assertTrue(oid_is_slh_dsa("2.16.840.1.101.3.4.3.20"))
        self.assertTrue(oid_is_slh_dsa("2.16.840.1.101.3.4.3.25"))
        self.assertFalse(oid_is_slh_dsa("2.16.840.1.101.3.4.3.18"))
        self.assertFalse(oid_is_slh_dsa("1.2.840.113549.1.1.11"))


def _name_list_bytes(names):
    joined = ",".join(names).encode()
    return struct.pack(">I", len(joined)) + joined


def _fake_kexinit_packet(kex, host_keys):
    payload = b"\x14" + bytes(16)
    payload += _name_list_bytes(kex)
    payload += _name_list_bytes(host_keys)
    for _ in range(6):
        payload += _name_list_bytes(["none"])
    payload += b"\x00" + struct.pack(">I", 0)
    pad_len = 8 - ((4 + 1 + len(payload)) % 8)
    if pad_len < 4:
        pad_len += 8
    return struct.pack(">I", 1 + len(payload) + pad_len) + bytes([pad_len]) + payload + bytes(pad_len)


def _probe_fake(kex, host_keys):
    """Run probe_ssh against a fake server offering kex and host_keys."""
    import socket
    packet = _fake_kexinit_packet(kex, host_keys)
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_9.6 FakeServer\r\n")
        conn.recv(4096)
        conn.sendall(packet)
        conn.close()
        server.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    result = ssh_verdict(probe_ssh("127.0.0.1", port=port, timeout=5.0))
    t.join(timeout=5)
    return result


class TestSSH(unittest.TestCase):
    def test_parse_kexinit(self):
        kex = ["mlkem768x25519-sha256", "curve25519-sha256"]
        payload = b"\x14" + bytes(16)
        payload += _name_list_bytes(kex)
        payload += _name_list_bytes(["ssh-ed25519"])
        for _ in range(6):
            payload += _name_list_bytes(["none"])
        payload += b"\x00" + struct.pack(">I", 0)
        parsed = parse_kexinit(payload)  # includes the type byte
        self.assertIn("mlkem768x25519-sha256", parsed["kex_algorithms"])
        self.assertEqual(parsed["server_host_key_algorithms"], ["ssh-ed25519"])

    def test_build_kexinit_offers_pq_first(self):
        packet = build_kexinit()
        # First name-list after type+cookie is the KEX list.
        body = packet[5:]  # strip length + pad-len byte
        self.assertEqual(body[0], 20)
        kex_len = struct.unpack(">I", body[17:21])[0]
        kex = body[21:21 + kex_len].decode()
        self.assertTrue(kex.startswith("mlkem768x25519-sha256"))

    def test_probe_against_fake_server(self):
        kex = ["mlkem768x25519-sha256", "curve25519-sha256",
               "ecdh-sha2-nistp256"]
        packet = _fake_kexinit_packet(kex, ["ssh-ed25519", "ssh-rsa"])
        import socket
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.listen(1)

        def serve():
            conn, _ = server.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.6 FakeServer\r\n")
            conn.recv(4096)
            conn.sendall(packet)
            conn.close()
            server.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        result = ssh_verdict(probe_ssh("127.0.0.1", port=port, timeout=5.0))
        t.join(timeout=5)
        self.assertIsNone(result.get("error"), result)
        self.assertEqual(result["negotiated_kex"], "mlkem768x25519-sha256")
        self.assertEqual(result["verdict"], "delivered-post-quantum")
        self.assertIn("mlkem768x25519-sha256", result["pq_kex_offered"])

    def test_mlkem768_level_below_strongest(self):
        result = _probe_fake(
            ["mlkem768x25519-sha256", "curve25519-sha256"],
            ["ssh-ed25519"])
        self.assertEqual(result["kem_level"], "ML-KEM-768")
        self.assertEqual(result["verdict"], "delivered-post-quantum")
        self.assertEqual(len(result["level_notes"]), 1)
        self.assertIn("ML-KEM-768 is below the strongest level, ML-KEM-1024",
                      result["level_notes"][0])

    def test_mlkem1024_level_and_hybrid_host_key(self):
        result = _probe_fake(
            ["mlkem1024x25519-sha256", "curve25519-sha256"],
            ["ssh-mldsa44-ed25519", "ssh-ed25519"])
        self.assertIsNone(result.get("error"), result)
        self.assertEqual(result["negotiated_kex"], "mlkem1024x25519-sha256")
        self.assertEqual(result["kem_level"], "ML-KEM-1024")
        self.assertEqual(result["level_notes"], [])
        self.assertEqual(result["verdict"], "delivered-post-quantum")
        self.assertIn("mlkem1024x25519-sha256", result["pq_kex_offered"])
        self.assertIn("ssh-mldsa44-ed25519", result["pq_host_key_offered"])


if __name__ == "__main__":
    unittest.main()
