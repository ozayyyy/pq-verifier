"""SSH KEXINIT observation, standard library only.

The client sends its own KEXINIT offering post-quantum key exchange
first, then reads the server's KEXINIT. The negotiated key exchange is
computed from the two lists exactly as RFC 4253 specifies: the first
algorithm in the client's list that also appears in the server's list.
No authentication is attempted and no session is established, the
probe stops after the KEXINIT exchange.
"""

import os
import socket
import struct

PQ_KEX = {
    "mlkem512x25519-sha256",
    "mlkem512x25519",
    "mlkem768x25519-sha256",
    "mlkem768x25519",
    "sntrup761x25519-sha256",
    "sntrup761x25519",
    "mlkem1024x25519-sha256",
    "mlkem1024x25519",
}
PQ_HOST_KEY_ALGS = {
    "ssh-mldsa44",
    "ssh-mldsa65",
    "ssh-mldsa87",
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "ssh-mldsa44-ed25519",
    "ssh-mldsa65-ed25519",
    "ssh-mldsa87-ed25519",
}

OUR_KEX = [
    "mlkem768x25519-sha256",
    "mlkem1024x25519-sha256",
    "mlkem512x25519-sha256",
    "sntrup761x25519-sha256",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha256",
]
OUR_HOST_KEY_ALGS = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-rsa",
]
OUR_CIPHERS = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-ctr"]
OUR_MACS = ["hmac-sha2-256", "hmac-sha2-512"]
OUR_COMPRESSION = ["none"]


class ProbeError(Exception):
    pass


class _Buffered:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(16384)
            if not chunk:
                raise ProbeError("connection closed by peer")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_line(self, limit=1024):
        while b"\n" not in self.buf:
            if len(self.buf) > limit:
                raise ProbeError("banner line too long")
            chunk = self.sock.recv(16384)
            if not chunk:
                raise ProbeError("connection closed before banner")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line + b"\n"


def _name_list(names):
    joined = ",".join(names).encode("ascii")
    return struct.pack(">I", len(joined)) + joined


def build_kexinit():
    """Build an SSH_MSG_KEXINIT packet offering post-quantum KEX first."""
    payload = b"\x14" + os.urandom(16)  # message type 20, cookie
    payload += _name_list(OUR_KEX)
    payload += _name_list(OUR_HOST_KEY_ALGS)
    payload += _name_list(OUR_CIPHERS) + _name_list(OUR_CIPHERS)
    payload += _name_list(OUR_MACS) + _name_list(OUR_MACS)
    payload += _name_list(OUR_COMPRESSION) + _name_list(OUR_COMPRESSION)
    payload += _name_list([]) + _name_list([])  # languages
    payload += b"\x00"  # first_kex_packet_follows = false
    payload += struct.pack(">I", 0)  # reserved
    # Pad to a multiple of 8, at least 4 bytes of padding.
    pad_len = 8 - ((4 + 1 + len(payload)) % 8)
    if pad_len < 4:
        pad_len += 8
    packet = struct.pack(">I", 1 + len(payload) + pad_len)
    packet += bytes([pad_len]) + payload + os.urandom(pad_len)
    return packet


def parse_kexinit(payload):
    """Parse the payload of an SSH_MSG_KEXINIT packet (after the type byte)."""
    if len(payload) < 17:
        raise ProbeError("KEXINIT payload too short")
    pos = 17  # type (1) + cookie (16)

    def read_list():
        nonlocal pos
        if pos + 4 > len(payload):
            raise ProbeError("KEXINIT truncated in name-list")
        size = struct.unpack(">I", payload[pos:pos + 4])[0]
        pos += 4
        if pos + size > len(payload):
            raise ProbeError("KEXINIT name-list overruns payload")
        text = payload[pos:pos + size].decode("ascii", "replace")
        pos += size
        return [n for n in text.split(",") if n]

    kex = read_list()
    host_key = read_list()
    enc_c2s = read_list()
    enc_s2c = read_list()
    mac_c2s = read_list()
    mac_s2c = read_list()
    comp_c2s = read_list()
    comp_s2c = read_list()
    return {
        "kex_algorithms": kex,
        "server_host_key_algorithms": host_key,
        "encryption_client_to_server": enc_c2s,
        "encryption_server_to_client": enc_s2c,
        "mac_client_to_server": mac_c2s,
        "mac_server_to_client": mac_s2c,
        "compression_client_to_server": comp_c2s,
        "compression_server_to_client": comp_s2c,
    }


def probe_ssh(host, port=22, timeout=10.0):
    """Probe one SSH server. Returns a result dict (error key on failure)."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as exc:
        return {"host": host, "port": port, "error": "connect failed: %s" % exc}
    try:
        sock.settimeout(timeout)
        buf = _Buffered(sock)
        banner = buf.read_line().decode("ascii", "replace").strip()
        sock.sendall(build_kexinit())
        # Read one SSH packet: length, padding length, payload.
        header = buf.read_exact(5)
        packet_len = struct.unpack(">I", header[0:4])[0]
        if packet_len < 2 or packet_len > 35000:
            return {"host": host, "port": port, "banner": banner,
                    "error": "bad SSH packet length %d" % packet_len}
        # header already consumed the 4-byte length and the padding-length
        # byte; the remaining packet_len - 1 bytes are payload + padding.
        rest = buf.read_exact(packet_len - 1)
        pad_len = header[4]
        payload = rest[:len(rest) - pad_len] if pad_len else rest
        if not payload or payload[0] != 20:
            return {"host": host, "port": port, "banner": banner,
                    "error": "first server packet is not KEXINIT (type %d)"
                    % (payload[0] if payload else -1)}
        parsed = parse_kexinit(payload)  # includes the type byte
        server_kex = parsed["kex_algorithms"]
        offered_pq = [a for a in server_kex if a in PQ_KEX]
        negotiated = None
        for alg in OUR_KEX:
            if alg in server_kex:
                negotiated = alg
                break
        host_keys = parsed["server_host_key_algorithms"]
        return {
            "host": host,
            "port": port,
            "banner": banner,
            "kex_algorithms_offered": server_kex,
            "pq_kex_offered": offered_pq,
            "negotiated_kex": negotiated,
            "negotiated_kex_is_pq": negotiated in PQ_KEX if negotiated else False,
            "server_host_key_algorithms": host_keys,
            "pq_host_key_offered": [a for a in host_keys if a in PQ_HOST_KEY_ALGS],
            "error": None,
        }
    except ProbeError as exc:
        return {"host": host, "port": port, "error": str(exc)}
    except (socket.timeout, ConnectionError, OSError) as exc:
        return {"host": host, "port": port, "error": "connection failed: %s" % exc}
    finally:
        try:
            sock.close()
        except OSError:
            pass
