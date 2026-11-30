"""Pure-Python cryptography needed by the verifier, standard library only.

This module implements only what the verifier needs to *observe* a TLS 1.3
handshake with a classical group:
  - X25519 (RFC 7748) for the classical key share,
  - AES-128/256 encryption (for AES-GCM decryption, which uses encryption only),
  - GHASH / AES-GCM decryption,
  - HKDF-SHA256 and the TLS 1.3 key schedule (RFC 8446 section 7).

It does NOT implement ML-KEM or ML-DSA. The verifier never completes a
post-quantum handshake: for a post-quantum group it reads the ServerHello
(the server's group choice) and then stops, because completing that
handshake would require an ML-KEM decapsulation it cannot do without a
post-quantum library. That limitation is stated in the README and the paper.
"""

import hashlib
import hmac as hmac_mod

# ---------------------------------------------------------------- X25519 ---

_P = 2 ** 255 - 19
_A24 = 121665


def _decode_u_coordinate(b):
    n = int.from_bytes(b, "little")
    n &= (1 << 255) - 1  # clear bit 255
    return n


def _decode_scalar(b):
    n = int.from_bytes(b, "little")
    n &= (1 << 254) - 8
    n |= 1 << 254
    return n


def _x25519_ladder(k, u):
    x1 = u
    x2, z2, x3, z3 = 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return x2 * pow(z2, _P - 2, _P) % _P


def x25519(private_key, public_key):
    """RFC 7748 X25519. Both arguments are 32 bytes; returns 32 bytes."""
    if len(private_key) != 32 or len(public_key) != 32:
        raise ValueError("X25519 keys must be 32 bytes")
    k = _decode_scalar(private_key)
    u = _decode_u_coordinate(public_key)
    return _x25519_ladder(k, u).to_bytes(32, "little")


def x25519_public(private_key):
    """Public key for a private key (base point u = 9)."""
    if len(private_key) != 32:
        raise ValueError("X25519 private key must be 32 bytes")
    k = _decode_scalar(private_key)
    return _x25519_ladder(k, 9).to_bytes(32, "little")


# ------------------------------------------------------------------- AES ---

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B,
    0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26,
    0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2,
    0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
    0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED,
    0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F,
    0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
    0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC,
    0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14,
    0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
    0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D,
    0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F,
    0x4B, 0xBD, 0x8B, 0x8A, 0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
    0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F,
    0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D)


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[t] for t in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w, nr


def aes_encrypt_block(key, block):
    """AES encryption of one 16-byte block. Key is 16, 24 or 32 bytes."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    w, nr = _expand_key(key)
    s = [[block[4 * c + r] for c in range(4)] for r in range(4)]
    for r in range(4):
        for c in range(4):
            s[r][c] ^= w[c][r]
    for rnd in range(1, nr):
        for r in range(4):
            for c in range(4):
                s[r][c] = _SBOX[s[r][c]]
        for r in range(4):
            s[r] = s[r][r:] + s[r][:r]
        for c in range(4):
            col = [s[r][c] for r in range(4)]
            s[0][c] = _mul(col[0], 2) ^ _mul(col[1], 3) ^ col[2] ^ col[3]
            s[1][c] = col[0] ^ _mul(col[1], 2) ^ _mul(col[2], 3) ^ col[3]
            s[2][c] = col[0] ^ col[1] ^ _mul(col[2], 2) ^ _mul(col[3], 3)
            s[3][c] = _mul(col[0], 3) ^ col[1] ^ col[2] ^ _mul(col[3], 2)
        for r in range(4):
            for c in range(4):
                s[r][c] ^= w[4 * rnd + c][r]
    for r in range(4):
        for c in range(4):
            s[r][c] = _SBOX[s[r][c]]
    for r in range(4):
        s[r] = s[r][r:] + s[r][:r]
    for r in range(4):
        for c in range(4):
            s[r][c] ^= w[4 * nr + c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))


# --------------------------------------------------------------- AES-GCM ---

def _gf_mult(x, y):
    # GF(2^128) multiplication, NIST reduction polynomial
    # R = 0xe1000000000000000000000000000000. Bits of x are scanned
    # most-significant first; y is shifted right each step.
    r = 0xE1000000000000000000000000000000
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v >>= 1
    return z


def _ghash(h, data):
    # H is a 128-bit integer; data is padded to a multiple of 16 bytes.
    h_int = int.from_bytes(h, "big")
    y = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16].ljust(16, b"\x00")
        y = _gf_mult(y ^ int.from_bytes(block, "big"), h_int)
    return y.to_bytes(16, "big")


def _gctr(key, icb, data):
    out = bytearray()
    counter = int.from_bytes(icb, "big")
    for i in range(0, len(data), 16):
        ks = aes_encrypt_block(key, counter.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(out)


def aes_gcm_decrypt(key, nonce, ciphertext_and_tag, aad=b""):
    """Decrypt AES-GCM. Returns plaintext, or None if the tag does not verify."""
    if len(ciphertext_and_tag) < 16:
        return None
    ct, tag = ciphertext_and_tag[:-16], ciphertext_and_tag[-16:]
    h = aes_encrypt_block(key, b"\x00" * 16)
    j0 = nonce + b"\x00\x00\x00\x01"
    pt = _gctr(key, (int.from_bytes(j0, "big") + 1).to_bytes(16, "big"), ct)
    # GHASH over AAD || CT || lengths
    gdata = aad
    gdata += b"\x00" * ((-len(aad)) % 16)
    gdata += ct
    gdata += b"\x00" * ((-len(ct)) % 16)
    gdata += len(aad).to_bytes(8, "big")
    gdata += len(ct).to_bytes(8, "big")
    # Note: lengths in GHASH are in bits.
    gdata = gdata[:-16] + (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = _ghash(h, gdata)
    expected = _gctr(key, j0, s)
    if not hmac_mod.compare_digest(expected, tag):
        return None
    return pt


# ------------------------------------------------------------------ HKDF ---

def hkdf_extract(salt, ikm):
    if salt is None:
        salt = b"\x00" * hashlib.sha256().digest_size
    return hmac_mod.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac_mod.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def hkdf_expand_label(secret, label, context, length):
    full_label = b"tls13 " + label
    hkdf_label = (
        length.to_bytes(2, "big")
        + bytes([len(full_label)]) + full_label
        + bytes([len(context)]) + context
    )
    return hkdf_expand(secret, hkdf_label, length)


def _transcript_hash(messages):
    return hashlib.sha256(b"".join(messages)).digest()


def tls13_handshake_keys(shared_secret, hello_messages):
    """Derive TLS 1.3 handshake traffic keys from the shared secret.

    hello_messages: list of handshake messages (ClientHello, ServerHello)
    as they appear on the wire (full handshake message, header included).
    Returns dict with client/server handshake key, IV, and finished keys.
    """
    zero = b"\x00" * 32
    early_secret = hkdf_extract(zero, zero)
    # Derive-Secret with an empty message list: the context is the
    # transcript hash of the empty string, not an empty context.
    derived = hkdf_expand_label(
        early_secret, b"derived", hashlib.sha256(b"").digest(), 32)
    handshake_secret = hkdf_extract(derived, shared_secret)
    th = _transcript_hash(hello_messages)
    client_hs = hkdf_expand_label(handshake_secret, b"c hs traffic", th, 32)
    server_hs = hkdf_expand_label(handshake_secret, b"s hs traffic", th, 32)
    return {
        "client_key": hkdf_expand_label(client_hs, b"key", b"", 16),
        "client_iv": hkdf_expand_label(client_hs, b"iv", b"", 12),
        "server_key": hkdf_expand_label(server_hs, b"key", b"", 16),
        "server_iv": hkdf_expand_label(server_hs, b"iv", b"", 12),
        "client_finished_key": hkdf_expand_label(client_hs, b"finished", b"", 32),
        "server_finished_key": hkdf_expand_label(server_hs, b"finished", b"", 32),
        "handshake_secret": handshake_secret,
    }


def tls13_finished_verify(finished_key, transcript_messages):
    th = _transcript_hash(transcript_messages)
    return hmac_mod.new(finished_key, th, hashlib.sha256).digest()
