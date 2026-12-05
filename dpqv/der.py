"""Minimal DER parser and X.509 certificate inspection, standard library only.

Only what the verifier needs: the signature algorithm OID of each
certificate in a chain, the subject public-key algorithm OID, issuer and
subject names, and validity dates. No chain validation is attempted, the
verifier reports what the server *presented*, it does not decide whether
the chain is trusted.
"""

from .constants import BASIC_CONSTRAINTS_OID, oid_name, oid_is_pq

# Universal tag numbers used here.
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_PRINTABLE_STRING = 0x13
TAG_IA5_STRING = 0x16
TAG_UTCTIME = 0x17
TAG_GENERALIZED_TIME = 0x18


class DerError(ValueError):
    pass


def read_tlv(data, offset=0):
    """Read one DER TLV at offset. Returns (tag, value_bytes, next_offset)."""
    if offset >= len(data):
        raise DerError("offset past end of data")
    tag = data[offset]
    offset += 1
    # Multi-byte tags are not expected in certificates; reject them plainly.
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tag not supported")
    if offset >= len(data):
        raise DerError("truncated length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or offset + nbytes > len(data):
            raise DerError("bad long-form length")
        length = int.from_bytes(data[offset:offset + nbytes], "big")
        offset += nbytes
    else:
        length = first
    if offset + length > len(data):
        raise DerError("value overruns data")
    return tag, data[offset:offset + length], offset + length


def read_children(value):
    """Parse the contents of a constructed value into a list of (tag, value)."""
    out = []
    offset = 0
    while offset < len(value):
        tag, val, offset = read_tlv(value, offset)
        out.append((tag, val))
    return out


def decode_oid(value):
    """Decode DER OID contents to dotted form."""
    if not value:
        raise DerError("empty OID")
    numbers = [value[0] // 40, value[0] % 40]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(current)
            current = 0
    if numbers[0] > 2:
        # First byte encodes 40*arc0 + arc1; values above 2 mean arc0=2.
        numbers = [2, value[0] - 80] + numbers[2:]
    return ".".join(str(n) for n in numbers)


def _parse_algorithm_identifier(value):
    """AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }"""
    children = read_children(value)
    if not children or children[0][0] != TAG_OID:
        raise DerError("AlgorithmIdentifier without OID")
    return decode_oid(children[0][1])


def _parse_name(value):
    """Best-effort RDNSequence -> 'CN=..., O=...' string."""
    parts = []
    try:
        for tag, rdn in read_children(value):
            for _t, atv in read_children(rdn):
                attrs = read_children(atv)
                if len(attrs) >= 2:
                    oid = decode_oid(attrs[0][1])
                    raw = attrs[1][1]
                    try:
                        text = raw.decode("utf-8", "replace")
                    except Exception:
                        text = raw.hex()
                    short = {"2.5.4.3": "CN", "2.5.4.6": "C",
                             "2.5.4.7": "L", "2.5.4.8": "ST",
                             "2.5.4.10": "O", "2.5.4.11": "OU"}.get(oid, oid)
                    parts.append("%s=%s" % (short, text))
    except DerError:
        return ""
    return ", ".join(parts)


def parse_certificate(der):
    """Parse one DER certificate. Returns a dict, or raises DerError."""
    tag, cert_value, _ = read_tlv(der, 0)
    if tag != TAG_SEQUENCE:
        raise DerError("certificate is not a SEQUENCE")
    children = read_children(cert_value)
    if len(children) < 3:
        raise DerError("certificate too short")
    # TBSCertificate is the first element (after an optional [0] version).
    tbs = children[0][1]
    tbs_children = read_children(tbs)
    # Skip explicit [0] version if present.
    idx = 0
    if tbs_children and tbs_children[0][0] == 0xA0:
        idx = 1
    # serial (INTEGER), signature (AlgorithmIdentifier), issuer (Name),
    # validity, subject, subjectPublicKeyInfo.
    if len(tbs_children) < idx + 6:
        raise DerError("TBSCertificate too short")
    sig_alg = _parse_algorithm_identifier(tbs_children[idx + 1][1])
    issuer = _parse_name(tbs_children[idx + 2][1])
    subject = _parse_name(tbs_children[idx + 4][1])
    spki_children = read_children(tbs_children[idx + 5][1])
    spki_alg = _parse_algorithm_identifier(spki_children[0][1]) if spki_children else ""
    # Named curve of the subject public key, for EC keys. The
    # AlgorithmIdentifier parameters carry the curve OID (for example
    # secp256r1); RSA and other key types carry NULL or no parameters.
    curve_oid = ""
    if spki_children:
        try:
            alg_children = read_children(spki_children[0][1])
            if len(alg_children) >= 2 and alg_children[1][0] == TAG_OID:
                curve_oid = decode_oid(alg_children[1][1])
        except DerError:
            curve_oid = ""
    # Whether this is a CA certificate, from the basicConstraints
    # extension (OID 2.5.29.19) in the [3] extensions block. The
    # extension value is a SEQUENCE whose first element is a BOOLEAN
    # cA flag when present; no flag means not a CA.
    is_ca = False
    try:
        for tag, value in tbs_children[idx + 6:]:
            if tag != 0xA3:
                continue
            # The [3] value holds the Extensions SEQUENCE; each child
            # of that SEQUENCE is one Extension SEQUENCE.
            for _t, exts_value in read_children(value):
                for _t2, ext_value in read_children(exts_value):
                    ext_children = read_children(ext_value)
                    if not ext_children:
                        continue
                    if decode_oid(ext_children[0][1]) != BASIC_CONSTRAINTS_OID:
                        continue
                    # The extension value is an OCTET STRING holding
                    # the DER SEQUENCE of the basicConstraints value.
                    seq = read_children(ext_children[-1][1])
                    if seq and seq[0][0] == TAG_SEQUENCE:
                        bc_value = read_children(seq[0][1])
                        if bc_value and bc_value[0][0] == TAG_BOOLEAN:
                            is_ca = bc_value[0][1] == b"\xff"
    except DerError:
        is_ca = False
    # Validity: two times.
    not_before = not_after = ""
    try:
        validity = read_children(tbs_children[idx + 3][1])
        if len(validity) >= 2:
            not_before = validity[0][1].decode("ascii", "replace")
            not_after = validity[1][1].decode("ascii", "replace")
    except DerError:
        pass
    return {
        "signature_algorithm_oid": sig_alg,
        "signature_algorithm": oid_name(sig_alg),
        "signature_algorithm_is_pq": oid_is_pq(sig_alg),
        "public_key_algorithm_oid": spki_alg,
        "public_key_algorithm": oid_name(spki_alg),
        "public_key_algorithm_is_pq": oid_is_pq(spki_alg),
        "public_key_curve_oid": curve_oid,
        "public_key_curve": oid_name(curve_oid) if curve_oid else "",
        "is_ca": is_ca,
        "issuer": issuer,
        "subject": subject,
        "not_before": not_before,
        "not_after": not_after,
    }


def parse_certificate_list(data):
    """Parse a TLS Certificate message certificate_list.

    data is the contents after the 1-byte context and 3-byte total length:
    a sequence of 3-byte-length-prefixed DER certificates, each followed
    by a 2-byte-length-prefixed extension block. Returns a list of dicts.
    """
    certs = []
    offset = 0
    while offset + 3 <= len(data):
        length = int.from_bytes(data[offset:offset + 3], "big")
        offset += 3
        if offset + length > len(data):
            break
        der = data[offset:offset + length]
        offset += length
        if offset + 2 > len(data):
            break
        ext_len = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2 + ext_len
        try:
            certs.append(parse_certificate(der))
        except DerError as exc:
            certs.append({"error": str(exc)})
    return certs
