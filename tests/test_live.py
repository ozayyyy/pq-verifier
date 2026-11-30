"""Live integration tests.

LocalServerTest runs a real OpenSSL 3.0 s_server (classical only) and
checks the full probe path end to end, including the pure-Python
TLS 1.3 handshake and Finished verification.

RealEndpointTest probes a small set of public hosts. It
asserts only that the probes return a verdict (not which verdict),
because the verdict is a measurement result, not a fixed expectation.
Skip it when there is no network.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dpqv.tls import probe_tls
from dpqv.verdict import gate_passes, tls_verdict

PORT = 18445


class LocalServerTest(unittest.TestCase):
    server = None
    tmpdir = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cert = os.path.join(cls.tmpdir.name, "cert.pem")
        key = os.path.join(cls.tmpdir.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", key, "-out", cert, "-days", "2", "-nodes",
             "-subj", "/CN=localhost"],
            check=True, capture_output=True)
        cls.server = subprocess.Popen(
            ["openssl", "s_server", "-accept", str(PORT),
             "-cert", cert, "-key", key, "-tls1_3", "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(40):
            try:
                s = socket.create_connection(("127.0.0.1", PORT), timeout=1)
                s.close()
                break
            except OSError:
                time.sleep(0.25)

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.wait(timeout=5)
        cls.tmpdir.cleanup()

    def test_local_classical_server(self):
        result = tls_verdict(probe_tls("127.0.0.1", port=PORT, timeout=10))
        self.assertEqual(result["mixed_selected_group_name"], "x25519")
        self.assertIsNotNone(result["pq_only_error"],
                             "classical server must fail the PQ-only offer")
        self.assertEqual(result["verdict"], "classical-only")
        self.assertTrue(result["finished_verified"],
                        "Finished must verify against the local server")
        self.assertEqual(len(result["certificates"]), 1)
        cert = result["certificates"][0]
        self.assertEqual(cert["signature_algorithm"], "sha256WithRSAEncryption")
        self.assertFalse(cert["signature_algorithm_is_pq"])
        self.assertEqual(cert["subject"], "CN=localhost")
        passed, _ = gate_passes(result, "pq-kex")
        self.assertFalse(passed, "classical-only server must fail the PQ gate")


GO_BIN = "/tmp/go/bin/go"
FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures",
                       "pq_test_server.go")
PQ_PORT = 18446
PQ_ECDSA_PORT = 18447


def _build_pq_server():
    binary = "/tmp/pq_test_server"
    if os.path.exists(binary):
        return binary
    if not os.path.exists(GO_BIN):
        return None
    subprocess.run([GO_BIN, "build", "-o", binary, FIXTURE],
                   check=True, capture_output=True,
                   cwd=os.path.dirname(FIXTURE))
    return binary


class PostQuantumServerTest(unittest.TestCase):
    """Probes against a real post-quantum server (Go 1.27.4, local).

    The ML-DSA server negotiates X25519MLKEM768 and authenticates with
    an ML-DSA-65 certificate; the ECDSA server negotiates the same key
    exchange with a classical certificate. These are the positive cases
    the classical-only server cannot provide.
    """
    servers = []

    @classmethod
    def setUpClass(cls):
        binary = _build_pq_server()
        if binary is None:
            raise unittest.SkipTest("Go 1.27 not available for PQ test server")
        for port, cert_type in ((PQ_PORT, "mldsa65"),
                                (PQ_ECDSA_PORT, "ecdsa")):
            proc = subprocess.Popen(
                [binary, "-addr", "127.0.0.1:%d" % port,
                 "-cert-type", cert_type],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cls.servers.append(proc)
            for _ in range(40):
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=1)
                    s.close()
                    break
                except OSError:
                    time.sleep(0.25)

    @classmethod
    def tearDownClass(cls):
        for proc in cls.servers:
            proc.terminate()
            proc.wait(timeout=5)

    def test_mldsa_server_delivers_full_post_quantum(self):
        result = tls_verdict(probe_tls("127.0.0.1", port=PQ_PORT, timeout=10))
        self.assertEqual(result["mixed_selected_group_name"], "X25519MLKEM768")
        self.assertEqual(result["pq_only_selected_group_name"], "X25519MLKEM768")
        self.assertEqual(result["verdict"], "delivered-post-quantum")
        self.assertTrue(result["finished_verified"])
        cert = result["certificates"][0]
        self.assertEqual(cert["signature_algorithm"], "ML-DSA-65")
        self.assertEqual(result["certificate_verify_scheme_name"], "ML-DSA-65")
        passed, _ = gate_passes(result, "full-pq")
        self.assertTrue(passed)

    def test_ecdsa_server_delivers_hybrid_kex_classical_auth(self):
        result = tls_verdict(probe_tls("127.0.0.1", port=PQ_ECDSA_PORT, timeout=10))
        self.assertEqual(result["mixed_selected_group_name"], "X25519MLKEM768")
        self.assertEqual(result["verdict"], "delivered-hybrid-key-exchange")
        self.assertIn("hybrid-kex-with-classical-auth", result["flags"])
        self.assertFalse(result["auth_pq"])
        passed, _ = gate_passes(result, "pq-kex")
        self.assertTrue(passed)
        passed, _ = gate_passes(result, "full-pq")
        self.assertFalse(passed)


if __name__ == "__main__":
    unittest.main()


PREFERENCE_PORT = 18449
PREFERENCE_FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures",
                                  "preference_server.py")


class PreferenceServerTest(unittest.TestCase):
    """Silent fallback, demonstrated on the wire.

    Go 1.27.4 and OpenSSL 3.5.4 both follow the client's group order,
    so neither can be configured to prefer a classical group. This test
    uses the minimal preference-order server in tests/fixtures, which
    prefers X25519 over X25519MLKEM768: the mixed offer gets a classical
    group while the post-quantum-only offer gets the post-quantum group.
    """
    server = None
    tmpdir = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cert = os.path.join(cls.tmpdir.name, "cert.pem")
        key = os.path.join(cls.tmpdir.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", key, "-out", cert, "-days", "2", "-nodes",
             "-subj", "/CN=localhost"],
            check=True, capture_output=True)
        cls.server = subprocess.Popen(
            [sys.executable, PREFERENCE_FIXTURE,
             "--addr", "127.0.0.1:%d" % PREFERENCE_PORT,
             "--cert", cert, "--key", key],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(40):
            if cls.server.poll() is not None:
                raise RuntimeError(
                    "preference server exited during startup with code %s"
                    % cls.server.returncode)
            try:
                s = socket.create_connection(("127.0.0.1", PREFERENCE_PORT),
                                             timeout=1)
                s.close()
                break
            except OSError:
                time.sleep(0.25)

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.wait(timeout=5)
        cls.tmpdir.cleanup()

    def test_preference_server_silent_fallback(self):
        result = tls_verdict(probe_tls("127.0.0.1", port=PREFERENCE_PORT,
                                       timeout=10))
        self.assertEqual(result["mixed_selected_group_name"], "x25519")
        self.assertEqual(result["pq_only_selected_group_name"],
                         "X25519MLKEM768")
        self.assertTrue(result["pq_supported"])
        self.assertFalse(result["delivered_pq_kex"])
        self.assertEqual(result["verdict"], "silent-fallback")
        self.assertIn("silent-fallback", result["flags"])
        self.assertTrue(result["finished_verified"],
                        "Finished must verify against the preference server")
        self.assertEqual(len(result["certificates"]), 1)
        cert = result["certificates"][0]
        self.assertEqual(cert["signature_algorithm"], "sha256WithRSAEncryption")
        self.assertEqual(result["certificate_verify_scheme_name"],
                         "rsa_pss_rsae_sha256")
        passed, _ = gate_passes(result, "pq-kex")
        self.assertFalse(passed,
                         "silent fallback must fail the PQ gate")
