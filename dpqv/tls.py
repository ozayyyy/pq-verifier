"""TLS 1.3 observation, standard library only.

Two probes, both of which read what the server *actually* sends:

1. Group-selection probe. A raw ClientHello is sent offering
   X25519MLKEM768 first, then classical groups. Only the ServerHello is
   read: the group the server selects is the key exchange that would be
   delivered to a client offering exactly that list. The connection is
   then closed — the handshake is deliberately not completed, because
   completing a post-quantum handshake would require an ML-KEM
   decapsulation this tool cannot do without a post-quantum library.
   A second probe offers only X25519MLKEM768: if the server selects it
   there but selects a classical group in the mixed probe, the server
   supports post-quantum key exchange but does not deliver it to the
   mixed offer. That is the silent-fallback case.

2. Certificate probe. A separate ClientHello offering only classical
   groups (X25519 first) is sent, and the handshake is completed with a
   pure-Python TLS 1.3 implementation (X25519, HKDF-SHA256, AES-128-GCM).
   The Certificate and CertificateVerify messages are parsed: the
   certificate signature algorithms and the signature scheme actually
   used to authenticate. This tells us whether authentication is
   post-quantum, independently of the key exchange.

No validation of the certificate chain is attempted. The tool reports
what was presented.
"""

import hashlib
import os
import socket
import struct

from . import constants as C
from .crypto import (
    aes_gcm_decrypt,
    tls13_finished_verify,
    tls13_handshake_keys,
    x25519,
    x25519_public,
)
from .der import parse_certificate_list

HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

SIG_ALGS_OFFERED = [
    0x0905,  # ML-DSA-65
    0x0904,  # ML-DSA-44
    0x0906,  # ML-DSA-87
    0x0807,  # ed25519
    0x0403,  # ecdsa_secp256r1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0804,  # rsa_pss_rsae_sha256
    0x0805,  # rsa_pss_rsae_sha384
    0x0401,  # rsa_pkcs1_sha256
    0x0501,  # rsa_pkcs1_sha384
]


class ProbeError(Exception):
    pass


class TLSAlertError(ProbeError):
    """The peer sent a TLS alert instead of a ServerHello.

    An alert in reply to a post-quantum-only offer is evidence, not a
    probe failure: the server is refusing the offered groups. The
    description code (40 = handshake_failure) is kept for the verdict.
    """

    def __init__(self, level, description):
        super().__init__("TLS alert level=%d description=%d" % (level, description))
        self.level = level
        self.description = description


# ------------------------------------------------------------ encoding ---

def _u8(n):
    return bytes([n])


def _u16(n):
    return struct.pack(">H", n)


def _u24(n):
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def _ext(ext_type, body):
    return _u16(ext_type) + _u16(len(body)) + body


def build_client_hello(host, groups, key_shares, legacy_session_id=b""):
    """Build a TLS 1.3 ClientHello record.

    groups: ordered list of NamedGroup code points (preference order).
    key_shares: dict group -> key-exchange bytes to advertise for that group.
    """
    random = os.urandom(32)
    # Cipher suites: AES-128-GCM first (the pure-Python client supports it),
    # then AES-256-GCM and ChaCha20-Poly1305 for the selection probe.
    suites = b"".join(_u16(s) for s in (0x1301, 0x1302, 0x1303))
    body = b"\x03\x03" + random
    body += _u8(len(legacy_session_id)) + legacy_session_id
    body += _u16(len(suites)) + suites
    body += _u8(1) + b"\x00"  # null compression

    extensions = b""
    if host:
        sni = host.encode("ascii", "ignore")
        extensions += _ext(0, _u16(len(sni) + 3) + _u8(0) + _u16(len(sni)) + sni)
    groups_body = _u16(2 * len(groups)) + b"".join(_u16(g) for g in groups)
    extensions += _ext(10, groups_body)
    sig_body = _u16(2 * len(SIG_ALGS_OFFERED)) + b"".join(
        _u16(s) for s in SIG_ALGS_OFFERED)
    extensions += _ext(13, sig_body)
    # signature_algorithms_cert (50) — same list.
    extensions += _ext(50, sig_body)
    extensions += _ext(43, _u8(2) + _u16(0x0304))  # supported_versions: TLS 1.3
    ks_body = b""
    for group, share in key_shares.items():
        ks_body += _u16(group) + _u16(len(share)) + share
    extensions += _ext(51, _u16(len(ks_body)) + ks_body)
    extensions += _ext(45, _u8(1) + _u8(1))  # psk_key_exchange_modes: psk_dhe_ke

    body += _u16(len(extensions)) + extensions
    handshake = _u8(1) + _u24(len(body)) + body
    return b"\x16\x03\x01" + _u16(len(handshake)) + handshake, random


def parse_server_hello(msg):
    """Parse a ServerHello handshake message body (after the 4-byte header)."""
    if len(msg) < 34:
        raise ProbeError("ServerHello too short")
    version = int.from_bytes(msg[0:2], "big")
    random = msg[2:34]
    pos = 34
    if pos >= len(msg):
        raise ProbeError("ServerHello truncated at session id")
    sid_len = msg[pos]
    pos += 1 + sid_len
    if pos + 3 > len(msg):
        raise ProbeError("ServerHello truncated at cipher suite")
    cipher = int.from_bytes(msg[pos:pos + 2], "big")
    pos += 3  # cipher suite + compression
    result = {
        "tls_version_field": version,
        "random": random,
        "cipher_suite": cipher,
        "is_hello_retry": random == HRR_RANDOM,
        "selected_group": None,
        "selected_version": None,
        "server_key_share": None,
    }
    if pos + 2 > len(msg):
        return result
    ext_len = int.from_bytes(msg[pos:pos + 2], "big")
    pos += 2
    end = min(len(msg), pos + ext_len)
    while pos + 4 <= end:
        ext_type = int.from_bytes(msg[pos:pos + 2], "big")
        ext_size = int.from_bytes(msg[pos + 2:pos + 4], "big")
        ext_body = msg[pos + 4:pos + 4 + ext_size]
        if ext_type == 51 and len(ext_body) >= 2:  # key_share
            result["selected_group"] = int.from_bytes(ext_body[0:2], "big")
            result["server_key_share"] = ext_body[4:]
        elif ext_type == 43 and len(ext_body) >= 2:  # supported_versions
            result["selected_version"] = int.from_bytes(ext_body[0:2], "big")
        pos += 4 + ext_size
    return result


# ------------------------------------------------------------- records ---

class _RecordReader:
    """Reads TLS records from a socket, buffering handshake bytes."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(16384)
            if not chunk:
                raise ProbeError("connection closed by peer")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_record(self):
        header = self._read_exact(5)
        rtype = header[0]
        length = int.from_bytes(header[3:5], "big")
        payload = self._read_exact(length)
        return rtype, payload


def _read_handshake_messages(reader, max_messages=8):
    """Read handshake messages until a non-handshake record type appears.

    Returns a list of (msg_type, body) and any leftover encrypted payload.
    Encrypted records are returned as ('encrypted', payload) entries.
    """
    messages = []
    while len(messages) < max_messages:
        rtype, payload = reader.read_record()
        if rtype == 21:  # alert
            level = payload[0] if payload else 0
            desc = payload[1] if len(payload) > 1 else 0
            raise TLSAlertError(level, desc)
        if rtype == 20:  # ChangeCipherSpec: ignore
            continue
        if rtype == 23:  # application data / encrypted handshake
            messages.append(("encrypted", payload))
            continue
        if rtype != 22:
            raise ProbeError("unexpected record type %d" % rtype)
        # Handshake record: may contain several messages.
        pos = 0
        while pos + 4 <= len(payload):
            mtype = payload[pos]
            mlen = int.from_bytes(payload[pos + 1:pos + 4], "big")
            body = payload[pos + 4:pos + 4 + mlen]
            if len(body) < mlen:
                raise ProbeError("truncated handshake message")
            messages.append((mtype, body))
            pos += 4 + mlen
        if messages:
            return messages
    return messages


# -------------------------------------------------------------- probes ---

def _hybrid_share(x25519_pub):
    """Key-share bytes for X25519MLKEM768.

    Order matters and is group-specific (draft-ietf-tls-ecdhe-mlkem-02
    section 4.1, confirmed in Go 1.27.4 crypto/tls/key_schedule.go):
    for X25519MLKEM768 the ML-KEM-768 encapsulation key comes FIRST
    (1184 bytes, the embedded genuinely generated key from constants),
    then the fresh X25519 public key (32 bytes). For the SecP groups the
    order is reversed. Getting this wrong makes servers answer
    illegal_parameter. This share is never used to complete a handshake:
    the verifier reads the ServerHello and stops.
    """
    return C.MLKEM768_PUBLIC_KEY + x25519_pub


def probe_group_selection(host, port=443, timeout=10.0, groups=None):
    """Offer `groups` and return the group the server selects.

    Returns a dict with selected_group (int or None), is_hello_retry,
    tls_version, cipher_suite, and error (None on success).
    """
    if groups is None:
        groups = [0x11EC, 0x001D, 0x0017, 0x0018]
    x25519_priv = os.urandom(32)
    x25519_pub = x25519_public(x25519_priv)
    key_shares = {}
    for group in groups:
        if group == 0x001D:
            key_shares[group] = x25519_pub
        elif group in C.HYBRID_KEY_SHARE_LEN:
            if group == 0x11EC:
                key_shares[group] = _hybrid_share(x25519_pub)
            else:
                # Other hybrid groups need a matching ML-KEM public key
                # for their parameter set; only X25519MLKEM768 is offered
                # with a key share. The group is still offered, and the
                # server may answer with a HelloRetryRequest for it.
                continue
        elif group in C.PURE_PQ_KEY_SHARE_LEN:
            if group == 0x0201:  # ML-KEM-768
                key_shares[group] = C.MLKEM768_PUBLIC_KEY
        elif group in (0x0017, 0x0018):
            # No key share offered for P-256/P-384 (server may retry for them).
            continue
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as exc:
        return {"error": "connect failed: %s" % exc}
    try:
        sock.settimeout(timeout)
        hello, _ = build_client_hello(host, groups, key_shares)
        sock.sendall(hello)
        reader = _RecordReader(sock)
        messages = _read_handshake_messages(reader, max_messages=2)
        for mtype, body in messages:
            if mtype == 2:  # ServerHello / HelloRetryRequest
                parsed = parse_server_hello(body)
                version = parsed["selected_version"] or parsed["tls_version_field"]
                return {
                    "selected_group": parsed["selected_group"],
                    "is_hello_retry": parsed["is_hello_retry"],
                    "tls_version": version,
                    "cipher_suite": parsed["cipher_suite"],
                    "error": None,
                    "alert": False,
                }
            if mtype == "encrypted":
                return {"error": "unexpected encrypted record before ServerHello",
                        "alert": False}
        return {"error": "no ServerHello received", "alert": False}
    except TLSAlertError as exc:
        return {"error": str(exc), "alert": True,
                "alert_description": exc.description}
    except ProbeError as exc:
        return {"error": str(exc), "alert": False}
    except (socket.timeout, ConnectionError, OSError) as exc:
        return {"error": "connection failed: %s" % exc}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_certificate(host, port=443, timeout=10.0):
    """Complete a classical TLS 1.3 handshake and parse the certificate chain.

    Returns a dict with tls_version, certificates (list), certificate_verify
    scheme, finished_verified (bool), and error (None on success).
    """
    x25519_priv = os.urandom(32)
    x25519_pub = x25519_public(x25519_priv)
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as exc:
        return {"error": "connect failed: %s" % exc}
    try:
        sock.settimeout(timeout)
        reader = _RecordReader(sock)
        groups = [0x001D, 0x0017, 0x0018]
        hello, _ = build_client_hello(host, groups, {0x001D: x25519_pub})
        sock.sendall(hello)
        # Transcript for key derivation: ClientHello, then ServerHello.
        # hello[5:] is the handshake message (record header stripped).
        transcript = [hello[5:]]
        messages = _read_handshake_messages(reader, max_messages=4)
        server_hello_body = None
        for mtype, body in messages:
            if mtype == 2:
                server_hello_body = body
                transcript.append(b"\x02" + len(body).to_bytes(3, "big") + body)
        if server_hello_body is None:
            return {"error": "no ServerHello received"}
        hello_parsed = parse_server_hello(server_hello_body)
        if hello_parsed["is_hello_retry"]:
            # Retry with the group the server asked for (classical only).
            group = hello_parsed["selected_group"]
            if group != 0x001D:
                return {"error": "HelloRetryRequest for unsupported group 0x%04x" % (group or 0)}
            hello2, _ = build_client_hello(host, groups, {0x001D: x25519_pub})
            sock.sendall(hello2)
            # Transcript after HRR (RFC 8446 section 4.4.1):
            # message_hash(ClientHello1), ClientHello2, ServerHello.
            h1 = hashlib.sha256(transcript[0]).digest()
            transcript = [b"\xfe" + (32).to_bytes(3, "big") + h1,
                          hello2[5:]]
            messages = _read_handshake_messages(reader, max_messages=4)
            server_hello_body = None
            for mtype, body in messages:
                if mtype == 2:
                    server_hello_body = body
                    transcript.append(b"\x02" + len(body).to_bytes(3, "big") + body)
            if server_hello_body is None:
                return {"error": "no ServerHello after HelloRetryRequest"}
            hello_parsed = parse_server_hello(server_hello_body)
        if hello_parsed["selected_group"] != 0x001D:
            return {"error": "server selected non-X25519 group 0x%04x"
                    % (hello_parsed["selected_group"] or 0)}
        if hello_parsed["selected_version"] not in (None, 0x0304):
            return {"error": "server negotiated TLS %s, not TLS 1.3"
                    % hex(hello_parsed["selected_version"] or 0)}
        if hello_parsed["cipher_suite"] != 0x1301:
            return {"error": "server selected cipher 0x%04x, need AES-128-GCM"
                    % hello_parsed["cipher_suite"]}
        server_share = hello_parsed["server_key_share"]
        if not server_share or len(server_share) != 32:
            return {"error": "server key share missing or wrong length"}
        shared = x25519(x25519_priv, server_share)
        keys = tls13_handshake_keys(shared, transcript)
        # Decrypt the remaining handshake records.
        seq = 0
        certs = []
        cert_verify_scheme = None
        finished_verified = False

        def decrypt_record(payload, key, iv, seq_no):
            nonce = bytes(a ^ b for a, b in zip(
                iv, seq_no.to_bytes(12, "big")))
            # TLS 1.3 record header (5 bytes) is the additional data.
            aad = b"\x17\x03\x03" + len(payload).to_bytes(2, "big")
            pt = aes_gcm_decrypt(key, nonce, payload, aad)
            return pt

        # Read encrypted records until Finished.
        while True:
            rtype, payload = reader.read_record()
            if rtype == 21:
                return {"error": "TLS alert during handshake"}
            if rtype == 20:
                continue
            if rtype != 23:
                return {"error": "unexpected record type %d" % rtype}
            pt = decrypt_record(payload, keys["server_key"], keys["server_iv"], seq)
            seq += 1
            if pt is None:
                return {"error": "handshake record failed authentication"}
            # Inner plaintext is a handshake message (type + 3-byte length
            # + body) followed by one inner content-type byte (0x16 for
            # handshake). The message type is the FIRST byte, not the last.
            if len(pt) < 5 or pt[-1] != 0x16:
                return {"error": "malformed inner plaintext"}
            message = pt[:-1]
            msg_type = message[0]
            body = message[4:]
            transcript.append(message)
            if msg_type == 11:  # Certificate
                if len(body) < 4:
                    return {"error": "Certificate message too short"}
                ctx_len = body[0]
                total_len = int.from_bytes(body[1 + ctx_len:4 + ctx_len], "big")
                cert_list = body[4 + ctx_len:4 + ctx_len + total_len]
                certs = parse_certificate_list(cert_list)
            elif msg_type == 15:  # CertificateVerify
                if len(body) >= 2:
                    cert_verify_scheme = int.from_bytes(body[0:2], "big")
            elif msg_type == 20:  # Finished
                expected = tls13_finished_verify(
                    keys["server_finished_key"], transcript[:-1])
                finished_verified = (body == expected)
                break
        return {
            "tls_version": 0x0304,
            "certificates": certs,
            "certificate_verify_scheme": cert_verify_scheme,
            "finished_verified": finished_verified,
            "error": None,
        }
    except ProbeError as exc:
        return {"error": str(exc)}
    except (socket.timeout, ConnectionError, OSError) as exc:
        return {"error": "connection failed: %s" % exc}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_tls(host, port=443, timeout=10.0):
    """Run all TLS probes for one host and return the combined result."""
    mixed = probe_group_selection(
        host, port, timeout, groups=[0x11EC, 0x001D, 0x0017, 0x0018])
    pq_only = probe_group_selection(
        host, port, timeout, groups=[0x11EC])
    cert = probe_certificate(host, port, timeout)
    return {
        "host": host,
        "port": port,
        "mixed_selected_group": mixed.get("selected_group"),
        "mixed_selected_group_name": (
            C.group_name(mixed["selected_group"]) if mixed.get("selected_group") is not None else None),
        "mixed_hello_retry": mixed.get("is_hello_retry", False),
        "mixed_error": mixed.get("error"),
        "mixed_alert": mixed.get("alert", False),
        "pq_only_selected_group": pq_only.get("selected_group"),
        "pq_only_selected_group_name": (
            C.group_name(pq_only["selected_group"]) if pq_only.get("selected_group") is not None else None),
        "pq_only_hello_retry": pq_only.get("is_hello_retry", False),
        "pq_only_error": pq_only.get("error"),
        "pq_only_alert": pq_only.get("alert", False),
        "tls_version": mixed.get("tls_version"),
        "certificates": cert.get("certificates", []),
        "certificate_verify_scheme": cert.get("certificate_verify_scheme"),
        "certificate_verify_scheme_name": (
            C.sig_name(cert["certificate_verify_scheme"])
            if cert.get("certificate_verify_scheme") is not None else None),
        "finished_verified": cert.get("finished_verified", False),
        "certificate_error": cert.get("error"),
    }
