"""Constants: TLS group and signature code points, X.509 OIDs.

Sources (checked 30 Nov 2026):
- X25519MLKEM768 = 0x11ec, SecP256r1MLKEM768 = 0x11eb, ML-KEM-768 = 0x0201:
  RFC 10024 / draft-kwiatkowski-tls-ecdhe-mlkem; IANA TLS Supported Groups.
- ML-DSA SignatureScheme values mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906,
  OIDs 2.16.840.1.101.3.4.3.17/.18/.19:
  draft-ietf-tls-mldsa-06 (Sep 2026), RFC 9881.
- ML-KEM OIDs 2.16.840.1.101.3.4.4.1/.2/.3: FIPS 203 / RFC 9935.
- Composite ML-DSA OIDs: RFC 10073 (Nov 2026).
"""

import base64

# --- TLS 1.3 supported groups (NamedGroup) ---
GROUP_NAMES = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0200: "ML-KEM-512",
    0x0201: "ML-KEM-768",
    0x0202: "ML-KEM-1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

PQ_GROUPS = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399}
HYBRID_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x6399}
PURE_PQ_GROUPS = {0x0200, 0x0201, 0x0202}
CLASSICAL_GROUPS = {0x0017, 0x0018, 0x0019, 0x001D, 0x001E}

# Key-share sizes for the hybrid groups: X25519 part + ML-KEM public key.
# X25519MLKEM768: 32-byte X25519 key + 1184-byte ML-KEM-768 public key.
HYBRID_KEY_SHARE_LEN = {
    0x11EC: 32 + 1184,
    0x11EB: 65 + 1184,  # uncompressed P-256 point
    0x11ED: 97 + 1568,  # uncompressed P-384 point + ML-KEM-1024 public key
}
PURE_PQ_KEY_SHARE_LEN = {0x0200: 800, 0x0201: 1184, 0x0202: 1568}

# --- TLS SignatureScheme values ---
SIG_NAMES = {
    0x0401: "rsa_pkcs1_sha256",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    0x0904: "ML-DSA-44",
    0x0905: "ML-DSA-65",
    0x0906: "ML-DSA-87",
}
PQ_SIG_SCHEMES = {0x0904, 0x0905, 0x0906}

# P-256 named-curve OID. From March 15, 2027, Chrome will stop trusting
# any TLS certificate chain containing a CA key on this curve.
P256_CURVE_OID = "1.2.840.10045.3.1.7"
# X.509 extension OID for basicConstraints.
BASIC_CONSTRAINTS_OID = "2.5.29.19"

# --- X.509 algorithm OIDs (dotted) ---
OID_NAMES = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10045.2.1": "EC public key",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.34": "secp384r1",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    # Composite ML-DSA (RFC 10073): a sample of the registered OIDs.
    "2.16.840.1.114027.80.8.1.1": "ML-DSA-44-RSA2048",
    "2.16.840.1.114027.80.8.1.5": "ML-DSA-65-ECDSA-P256",
    "2.16.840.1.114027.80.8.1.6": "ML-DSA-65-ECDSA-P384",
    "2.16.840.1.114027.80.8.1.9": "ML-DSA-65-Ed25519",
    "2.16.840.1.114027.80.8.1.13": "ML-DSA-87-ECDSA-P384",
}

PQ_OIDS = {
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
    "2.16.840.1.101.3.4.3.20",
    "2.16.840.1.101.3.4.3.21",
    "2.16.840.1.101.3.4.3.22",
    "2.16.840.1.101.3.4.3.23",
    "2.16.840.1.101.3.4.3.24",
    "2.16.840.1.101.3.4.3.25",
    "2.16.840.1.101.3.4.4.1",
    "2.16.840.1.101.3.4.4.2",
    "2.16.840.1.101.3.4.4.3",
}
# SLH-DSA signature algorithm OIDs (FIPS 205). SLH-DSA is hash-based,
# not lattice-based, so it is the unstructured backup if structured
# lattices weaken.
SLH_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.20",
    "2.16.840.1.101.3.4.3.21",
    "2.16.840.1.101.3.4.3.22",
    "2.16.840.1.101.3.4.3.23",
    "2.16.840.1.101.3.4.3.24",
    "2.16.840.1.101.3.4.3.25",
}
# OIDs under the composite-ML-DSA arc are treated as post-quantum too.
COMPOSITE_MLDSA_ARC = "2.16.840.1.114027.80.8.1."


def oid_is_pq(oid):
    """True if an X.509 algorithm OID is a post-quantum algorithm."""
    if oid in PQ_OIDS:
        return True
    if oid.startswith(COMPOSITE_MLDSA_ARC):
        return True
    return False


def oid_is_slh_dsa(oid):
    """True if an X.509 algorithm OID is an SLH-DSA signature algorithm."""
    return oid in SLH_DSA_OIDS


# --- Parameter levels ---------------------------------------------------
# The parameter level a group or algorithm negotiates. ML-KEM-1024 and
# ML-DSA-87 are the strongest standardised levels. Guidance issued
# after November 2026 recommends the highest security level the
# application can support, so the verifier reports the level it
# observed and notes when it is below the strongest.
GROUP_KEM_LEVEL = {
    0x0200: "ML-KEM-512",
    0x0201: "ML-KEM-768",
    0x0202: "ML-KEM-1024",
    0x11EB: "ML-KEM-768",
    0x11EC: "ML-KEM-768",
    0x11ED: "ML-KEM-1024",
}
STRONGEST_KEM_LEVEL = "ML-KEM-1024"
STRONGEST_SIG_LEVEL = "ML-DSA-87"
MLDSA_LEVELS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}


def kem_level_for_group(code):
    """ML-KEM parameter level for a TLS group code, or None."""
    if code is None:
        return None
    return GROUP_KEM_LEVEL.get(code)


def kem_level_for_kex_name(name):
    """ML-KEM parameter level for an SSH KEX algorithm name, or None."""
    if not name:
        return None
    for level in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        if name.startswith("mlkem" + level.rsplit("-", 1)[1]):
            return level
    return None


def group_name(code):
    return GROUP_NAMES.get(code, "unknown-0x%04x" % code)


def sig_name(code):
    return SIG_NAMES.get(code, "unknown-0x%04x" % code)


def oid_name(oid):
    return OID_NAMES.get(oid, oid)


# --- Offered ML-KEM-768 public key -------------------------------------
# A genuinely generated ML-KEM-768 public key (1184 bytes), used as the
# key share the verifier offers for post-quantum groups. It was generated
# on 30 Nov 2026 with the `cryptography` library (50.0.2)
# MLKEM768PrivateKey.generate(); only the public bytes are embedded here.
# The matching private key was never saved and is not needed: the verifier
# reads the ServerHello and stops, it never completes a post-quantum
# handshake, so it never decapsulates. A random 1184 bytes will NOT do,
# servers validate the public key and answer with an illegal_parameter
# alert (verified against Go 1.27.4, 30 Nov 2026).
MLKEM768_PUBLIC_KEY = base64.b64decode(
    "IsZz5WW4yRdImwLFBid4vfBbkEkGiRRB0+e/tPYileNttIK8HgbMjfRR6NRLzCJatBt7l5tZ09Ic"
    "E+s2dGm3cEpdVGJpfbChiMJho4HC+eYzVGK3FhoHHbC1TRxS6kqFNzOvVJZErbp8jdR/iXKvT6kX"
    "nIYrY6MUflulZSlt6UmRN3Iw3zU4ZlA1jGAk3BciSGOGcQJWWMwWNlSP6nUtR8Wr0ZcDC5TNWsVR"
    "1dZ/qpKa/2hBf7hOamvJzFSah1c6k/U4fTs9BSk4nqqKSdRDMiwT0+TFitSMvwFr7wCh8mc1m3qD"
    "qpZX0+ic6nUBHlQLrCohjnE4BACioOEzwqbJ/iIzGGHINkFHJaI6jBYazJxtKYuF+ktZZHOkMxhR"
    "CrljlJgvj+CXDBkKHNKd8ojMC+wTdULAwFyddwbBXnSN8qEyPIQo4uZiO9UIlWmpmyS7epFhJ1ta"
    "QbbNJQWWydzNs8CiPuVADdKyBixqODKUefJcVwJ0s5vFE5EsSnlZVUOe9cgtTWaMbZy6t5XKqFhP"
    "JKeNapuBVeiwG8VxKWo/7oEPbywjQWqk6SMM4ldZmjyA0sqFAQiYyMQanKNkoqczqOgsMNy9uHI6"
    "diOIAuayf8gbjsONzTcKsdtPWVF7C0fCuOkvszrDuIzPK3td9TSxVAQzfxswDzhV9lyPu+tUqmB3"
    "+ny2EpYHFXGF4DWGn+RqKElmsAIMlvmPElxzYWN6swxGR5UR0pqzdUM5zYJqtOFbcXdnNtHJ0Bcs"
    "qhCDfcou1BuFlIAiTqBN5JtZ33Yj6cY6jVSWxVl/AmEnCaFtrGfCiskowWY5Zygbk4S9EaqBD/w4"
    "GAcTT+A0WoaLhLcFjsQlP9Go0ii6PXo/r1l9ipOKKjd89zwiTCEu1JSYmsKp6XQrFTFInhBm1SYX"
    "mMFMQBBC7UabaMJhAImdkDTNM6AyVeIAgMFNdYK1H+Kg3XoHVqQX7reCNfBIOyzFdOGgrvcJxFe+"
    "QVJk/1a7rvZlFRuQMcKsQ+K1aKwn/XgaXJFPqUGamCqug+ayT1GZD5wiARrLVTE+tSlBLgeq6wAG"
    "02jBbBM5/bVX09uKm7tL0Li4LJDOQjZZdNFY9pFZo6TGPfhq7wheJswxGlkWrqOCj3CGK7J1i6c4"
    "waQ7VVQNEjtTogmWQWaRQgVeEpdj01vJI0ldcch5/ZhV+MlzgrEqRzZp5JoHS/RBZkiDFTtIf0Nr"
    "/YykKvxu4viUM4oJFNig5lxiK0t/CMlSflo108MP6zllUxqEN1CeUEY2HQhhZMZVhiBdvslocpQZ"
    "S/FU3YpAdqi/ZzktdMVR9FstWKRJsfKSRNIZ91cPdZxkaLqNH9Sb6IQ54vViWWmFtspSrPa0+reM"
    "rSRqnETKjqWiRvgSmZY//Hmu9lV5eHoZgFaDwAxwwbJ9JJAFoEpY0gqexrw+kdBUudyPV9EJVqgY"
    "Oze4gcFpJwjJiZIE4ukdg3oTJEmXbwUSH9dD7NAeJGMjDzwaW/QL1HofvyW7tnOvRydeEmyGgzMC"
    "PfCSCpWhFXyUgVlFUnKlnb+QgOT4aWpSFV9jdwxUWWi67nxmb8WjaKNAxz0="
)
