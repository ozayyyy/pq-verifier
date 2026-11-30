"""Minimal TLS 1.3 server that selects groups by SERVER preference order.

Test fixture, not part of the verifier. It exists because the two
production stacks available in the lab cannot demonstrate a silent
fallback: Go 1.27.4 and OpenSSL 3.5.4 both follow the CLIENT's group
order when selecting a TLS 1.3 group, so listing X25519 first in the
server configuration has no effect — a client offering X25519MLKEM768
first still gets it. This server implements the other order on purpose:
it prefers X25519 over X25519MLKEM768, so a mixed offer gets a
classical group while a post-quantum-only offer gets the post-quantum
group. That is the silent-fallback case, demonstrated on the wire.

What it does:
- Parses the ClientHello supported_groups and key_share extensions.
- Selects the first group in SERVER_PREFERENCE that the client offered.
- Sends a ServerHello with that group.
- If X25519 was selected, completes a classical TLS 1.3 handshake
  (EncryptedExtensions, Certificate, CertificateVerify with RSA-PSS,
  Finished) using the verifier's own pure-Python crypto for X25519,
  AES-GCM, and the key schedule. CertificateVerify is signed by
  shelling out to the system `openssl dgst` command, because the
  standard library has no RSA.
- If X25519MLKEM768 was selected, it sends the ServerHello and stops:
  completing that handshake would need an ML-KEM decapsulation this
  fixture does not implement. The verifier's group probes read the
  ServerHello and stop, so this is enough for the group-selection
  demonstration. The key share it sends for the post-quantum group is
  1088 random bytes (a ciphertext placeholder) followed by a fresh
  X25519 share; it is never used for a real key exchange.

Run: python3 preference_server.py --addr 127.0.0.1:18449 \
         --cert /path/cert.pem --key /path/key.pem
"""

import argparse
import base64
import hashlib
import hmac as hmac_mod
import os
import socket
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from dpqv.crypto import (
    _gctr,
    _ghash,
    aes_encrypt_block,
    tls13_finished_verify,
    tls13_handshake_keys,
    x25519,
    x25519_public,
)

# Server preference order: classical first, post-quantum second.
SERVER_PREFERENCE = [0x001D, 0x11EC]  # x25519, X25519MLKEM768


def aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    """AES-GCM encryption, the mirror of dpqv.crypto.aes_gcm_decrypt."""
    h = aes_encrypt_block(key, b"\x00" * 16)
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = _gctr(key, (int.from_bytes(j0, "big") + 1).to_bytes(16, "big"),
               plaintext)
    gdata = aad + b"\x00" * ((-len(aad)) % 16)
    gdata += ct + b"\x00" * ((-len(ct)) % 16)
    gdata += (len(aad) * 8).to_bytes(8, "big")
    gdata += (len(ct) * 8).to_bytes(8, "big")
    s = _ghash(h, gdata)
    tag = _gctr(key, j0, s)
    return ct + tag


def _u16(n):
    return struct.pack(">H", n)


def _u24(n):
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def _read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return buf


def parse_client_hello(body):
    """Parse a ClientHello body. Returns (session_id, groups, key_shares)."""
    if len(body) < 34:
        raise ValueError("ClientHello too short")
    pos = 34
    sid_len = body[pos]
    pos += 1
    session_id = body[pos:pos + sid_len]
    pos += sid_len
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return session_id, [], {}
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = min(len(body), pos + ext_len)
    groups = []
    key_shares = {}
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_size = int.from_bytes(body[pos + 2:pos + 4], "big")
        ext_body = body[pos + 4:pos + 4 + ext_size]
        if ext_type == 10:  # supported_groups
            glen = int.from_bytes(ext_body[0:2], "big")
            for i in range(2, 2 + glen, 2):
                groups.append(int.from_bytes(ext_body[i:i + 2], "big"))
        elif ext_type == 51:  # key_share
            klen = int.from_bytes(ext_body[0:2], "big")
            kpos = 2
            kend = 2 + klen
            while kpos + 4 <= kend:
                group = int.from_bytes(ext_body[kpos:kpos + 2], "big")
                slen = int.from_bytes(ext_body[kpos + 2:kpos + 4], "big")
                key_shares[group] = ext_body[kpos + 4:kpos + 4 + slen]
                kpos += 4 + slen
        pos += 4 + ext_size
    return session_id, groups, key_shares


def load_cert_der(cert_pem_path):
    """Read a PEM certificate file and return the DER bytes."""
    text = open(cert_pem_path).read()
    b64 = "".join(line.strip() for line in text.splitlines()
                  if line and not line.startswith("-----"))
    return base64.b64decode(b64)


def rsa_pss_sign(key_pem_path, content):
    """RSA-PSS (SHA-256, salt length 32) signature via the openssl CLI."""
    with open("/tmp/preference_server_content.bin", "wb") as f:
        f.write(content)
    out = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_pem_path,
         "-sigopt", "rsa_padding_mode:pss",
         "-sigopt", "rsa_pss_saltlen:32",
         "-out", "/tmp/preference_server_sig.bin",
         "/tmp/preference_server_content.bin"],
        capture_output=True)
    if out.returncode != 0:
        raise RuntimeError("openssl dgst sign failed: %s" % out.stderr.decode())
    with open("/tmp/preference_server_sig.bin", "rb") as f:
        return f.read()


class PreferenceServer:
    def __init__(self, cert_pem_path, key_pem_path):
        self.cert_der = load_cert_der(cert_pem_path)
        self.key_pem_path = key_pem_path

    def handle(self, conn):
        try:
            header = _read_exact(conn, 5)
        except ConnectionError:
            return
        if header[0] != 0x16:
            return
        length = int.from_bytes(header[3:5], "big")
        try:
            payload = _read_exact(conn, length)
        except ConnectionError:
            return
        if len(payload) < 4 or payload[0] != 1:  # not a ClientHello
            return
        hello_len = int.from_bytes(payload[1:4], "big")
        hello_body = payload[4:4 + hello_len]
        client_hello_msg = payload[:4 + hello_len]
        try:
            session_id, groups, key_shares = parse_client_hello(hello_body)
        except (ValueError, IndexError):
            self._send_alert(conn, 47)  # illegal_parameter
            return
        selected = None
        for group in SERVER_PREFERENCE:
            if group in groups:
                selected = group
                break
        if selected is None:
            self._send_alert(conn, 40)  # handshake_failure
            return
        print("selected group 0x%04x for offered groups %s"
              % (selected, [hex(g) for g in groups]), file=sys.stderr)
        if selected == 0x11EC:
            self._send_server_hello_pq(conn, session_id)
            return
        # Classical group: complete the handshake.
        self._complete_classical_handshake(conn, session_id,
                                           client_hello_msg, key_shares)

    def _send_alert(self, conn, description):
        try:
            conn.sendall(b"\x15\x03\x03" + _u16(2) + bytes([2, description]))
        except OSError:
            pass

    def _server_hello(self, session_id, group, share):
        body = b"\x03\x03" + os.urandom(32)
        body += bytes([len(session_id)]) + session_id
        body += _u16(0x1301) + b"\x00"  # AES-128-GCM, null compression
        extensions = _u16(43) + _u16(2) + _u16(0x0304)  # supported_versions
        ks = _u16(group) + _u16(len(share)) + share
        extensions += _u16(51) + _u16(len(ks)) + ks
        body += _u16(len(extensions)) + extensions
        msg = b"\x02" + _u24(len(body)) + body
        record = b"\x16\x03\x01" + _u16(len(msg)) + msg
        return msg, record

    def _send_server_hello_pq(self, conn, session_id):
        # 1088-byte ciphertext placeholder + fresh X25519 share.
        share = os.urandom(1088) + x25519_public(os.urandom(32))
        _, record = self._server_hello(session_id, 0x11EC, share)
        try:
            conn.sendall(record)
        except OSError:
            pass

    def _complete_classical_handshake(self, conn, session_id,
                                      client_hello_msg, key_shares):
        server_priv = os.urandom(32)
        server_pub = x25519_public(server_priv)
        server_hello_msg, record = self._server_hello(session_id, 0x001D,
                                                      server_pub)
        client_share = key_shares.get(0x001D)
        if not client_share or len(client_share) != 32:
            self._send_alert(conn, 40)
            return
        shared = x25519(server_priv, client_share)
        transcript = [client_hello_msg, server_hello_msg]
        keys = tls13_handshake_keys(shared, transcript)
        try:
            conn.sendall(record)
        except OSError:
            return
        seq = 0

        def send_encrypted(msg_type, body):
            nonlocal seq
            msg = bytes([msg_type]) + _u24(len(body)) + body
            transcript.append(msg)
            inner = msg + b"\x16"
            nonce = bytes(a ^ b for a, b in zip(
                keys["server_iv"], seq.to_bytes(12, "big")))
            # Ciphertext length is plaintext length plus the 16-byte tag,
            # so the AAD (which carries that length) is known up front.
            aad = b"\x17\x03\x03" + _u16(len(inner) + 16)
            ct_tag = aes_gcm_encrypt(keys["server_key"], nonce, inner, aad=aad)
            conn.sendall(b"\x17\x03\x03" + _u16(len(ct_tag)) + ct_tag)
            seq += 1

        try:
            # EncryptedExtensions (empty).
            send_encrypted(8, b"\x00\x00")
            # Certificate: one RSA certificate, no extensions.
            entry = _u24(len(self.cert_der)) + self.cert_der + _u16(0)
            cert_body = b"\x00" + _u24(len(entry)) + entry
            send_encrypted(11, cert_body)
            # CertificateVerify: RSA-PSS over the transcript hash.
            th = hashlib.sha256(b"".join(transcript)).digest()
            content = (b"\x20" * 64
                       + b"TLS 1.3, server CertificateVerify"
                       + b"\x00" + th)
            sig = rsa_pss_sign(self.key_pem_path, content)
            verify_body = _u16(0x0804) + _u16(len(sig)) + sig
            send_encrypted(15, verify_body)
            # Finished.
            verify_data = tls13_finished_verify(
                keys["server_finished_key"], transcript)
            send_encrypted(20, verify_data)
        except OSError:
            # The group-selection probes close after the ServerHello;
            # a broken pipe here just means the client went away.
            return
        # The verifier's certificate probe stops after Finished without
        # sending its own. Wait briefly for it, then close.
        try:
            conn.settimeout(2)
            conn.recv(4096)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--addr", default="127.0.0.1:18449")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    host, port = args.addr.rsplit(":", 1)
    server = PreferenceServer(args.cert, args.key)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, int(port)))
    sock.listen(16)
    print("preference server listening on %s" % args.addr, file=sys.stderr)
    try:
        while True:
            conn, _ = sock.accept()
            try:
                server.handle(conn)
            except Exception as exc:  # keep serving after a bad handshake
                print("connection error: %s" % exc, file=sys.stderr)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
