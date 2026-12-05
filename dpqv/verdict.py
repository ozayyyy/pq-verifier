"""Verdict rules: turn raw probe observations into a verdict.

Definitions (these are the paper's definitions, in plain language):
- Advertised post-quantum support: the server selects a post-quantum
  group when the client offers only that group. The server is capable
  of post-quantum key exchange.
- Delivered post-quantum key exchange: the server selects a post-quantum
  group when the client offers post-quantum first, then classical groups
 , the offer a normal modern client makes.
- Silent fallback: the server is capable of post-quantum key exchange
  (advertised) but selects a classical group for the mixed offer
  (not delivered). Nothing breaks, nothing errors; the session is
  simply classical.
- Post-quantum authentication: the leaf certificate's signature
  algorithm, or the CertificateVerify signature scheme, is ML-DSA
  (or another post-quantum scheme). Key exchange and authentication
  are judged separately, a session can have one without the other.
"""

from .constants import (
    MLDSA_LEVELS,
    P256_CURVE_OID,
    PQ_GROUPS,
    PQ_SIG_SCHEMES,
    STRONGEST_KEM_LEVEL,
    STRONGEST_SIG_LEVEL,
    kem_level_for_group,
    kem_level_for_kex_name,
    oid_is_pq,
    oid_is_slh_dsa,
)


def _is_pq_group(code):
    return code in PQ_GROUPS if code is not None else False


def _cert_is_slh_dsa(cert):
    """True if a parsed certificate uses SLH-DSA for signing or its key."""
    if oid_is_slh_dsa(cert.get("signature_algorithm_oid", "")):
        return True
    if oid_is_slh_dsa(cert.get("public_key_algorithm_oid", "")):
        return True
    for name in (cert.get("signature_algorithm", ""),
                 cert.get("public_key_algorithm", "")):
        if name.startswith("SLH-DSA"):
            return True
    return False


def _cert_is_p256_ca(cert):
    """True if a parsed certificate is a CA certificate whose public
    key is on the P-256 curve. Only CA keys are covered by Chrome's
    March 2027 rule; a P-256 leaf key is not."""
    if not cert.get("is_ca"):
        return False
    if cert.get("public_key_curve_oid") == P256_CURVE_OID:
        return True
    return cert.get("public_key_curve") == "secp256r1"


def _below_strongest_note(observed, strongest):
    return ("Negotiated %s is below the strongest level, %s. Guidance "
            "recommends the highest security level the application can "
            "support." % (observed, strongest))


def tls_verdict(result):
    """Compute the TLS verdict for a probe_tls() result dict. Returns a
    new dict with verdict, flags, and a one-line summary. Does not mutate
    the input."""
    out = dict(result)
    flags = []
    mixed_group = result.get("mixed_selected_group")
    pq_only_group = result.get("pq_only_selected_group")
    mixed_hrr = result.get("mixed_hello_retry", False)
    pq_only_hrr = result.get("pq_only_hello_retry", False)

    # Post-quantum support: selected a PQ group in either probe, or sent a
    # HelloRetryRequest asking for a PQ group.
    pq_supported = (
        _is_pq_group(mixed_group)
        or _is_pq_group(pq_only_group)
        or (mixed_hrr and _is_pq_group(mixed_group))
        or (pq_only_hrr and _is_pq_group(pq_only_group))
    )
    delivered_pq_kex = _is_pq_group(mixed_group) or (
        mixed_hrr and _is_pq_group(mixed_group))

    certs = result.get("certificates") or []
    leaf = certs[0] if certs else None
    leaf_pq = False
    leaf_slh_dsa = False
    chain_pq = False
    if leaf:
        leaf_pq = bool(leaf.get("signature_algorithm_is_pq")
                       or leaf.get("public_key_algorithm_is_pq"))
        leaf_slh_dsa = _cert_is_slh_dsa(leaf)
    for cert in certs:
        if cert.get("signature_algorithm_is_pq") or cert.get("public_key_algorithm_is_pq"):
            chain_pq = True
    verify_scheme = result.get("certificate_verify_scheme")
    verify_pq = verify_scheme in PQ_SIG_SCHEMES if verify_scheme is not None else False
    auth_pq = leaf_pq or verify_pq

    # Parameter levels. The key exchange level comes from the group the
    # server selected for the mixed offer. The authentication level comes
    # from the leaf signature algorithm, falling back to the
    # CertificateVerify scheme when the leaf carries no ML-DSA level.
    kem_level = kem_level_for_group(mixed_group) if delivered_pq_kex else None
    auth_level = None
    if leaf and leaf.get("signature_algorithm") in MLDSA_LEVELS:
        auth_level = leaf["signature_algorithm"]
    elif result.get("certificate_verify_scheme_name") in MLDSA_LEVELS:
        auth_level = result["certificate_verify_scheme_name"]
    level_notes = []
    if kem_level and kem_level != STRONGEST_KEM_LEVEL:
        level_notes.append(_below_strongest_note(kem_level, STRONGEST_KEM_LEVEL))
    if auth_level and auth_level != STRONGEST_SIG_LEVEL:
        level_notes.append(_below_strongest_note(auth_level, STRONGEST_SIG_LEVEL))

    if delivered_pq_kex and not auth_pq:
        flags.append("hybrid-kex-with-classical-auth")
    if leaf_pq and len(certs) > 1:
        rest_classical = all(
            not (c.get("signature_algorithm_is_pq")
                 or c.get("public_key_algorithm_is_pq"))
            for c in certs[1:])
        if rest_classical:
            flags.append("post-quantum-leaf-on-classical-chain")
    if leaf_slh_dsa and len(certs) > 1:
        rest_classical = all(
            not (c.get("signature_algorithm_is_pq")
                 or c.get("public_key_algorithm_is_pq"))
            for c in certs[1:])
        if rest_classical:
            flags.append("slh-dsa-leaf-on-classical-chain")
    if delivered_pq_kex and auth_pq:
        flags.append("post-quantum-authentication")

    # Chrome March 2027 rule: from March 15, 2027, Chrome will stop
    # trusting any certificate chain containing a CA key on P-256.
    # The rule covers CA certificates only, not the leaf's own key.
    p256_ca_keys = [
        {"index": i, "subject": cert.get("subject", "")}
        for i, cert in enumerate(certs) if _cert_is_p256_ca(cert)
    ]
    chrome_2027_blocked = bool(p256_ca_keys)
    if chrome_2027_blocked:
        flags.append("p256-ca-key")

    notes = list(level_notes)
    if "slh-dsa-leaf-on-classical-chain" in flags:
        notes.append("SLH-DSA is hash-based, not lattice-based, so it is "
                     "the unstructured backup if structured lattices weaken.")
    if chrome_2027_blocked:
        affected = ", ".join(
            "certificate %d (%s)" % (entry["index"], entry["subject"] or "no subject")
            for entry in p256_ca_keys)
        notes.append("Chrome will stop trusting certificate chains "
                     "containing a P-256 CA key from March 15, 2027. "
                     "Replace the certificate with one from a CA that "
                     "does not use P-256. Affected: %s." % affected)

    errors = [e for e in (result.get("mixed_error"),
                          result.get("pq_only_error"),
                          result.get("certificate_error")) if e]
    if result.get("mixed_error") and result.get("pq_only_error"):
        # Both group probes failed: there is no verdict at all.
        verdict = "error"
    elif result.get("pq_only_error") and result.get("pq_only_alert") \
            and not result.get("mixed_error"):
        # The server answered the post-quantum-only offer with a TLS
        # alert: it refused the offered groups. That is evidence of no
        # post-quantum support, not a probe failure, provided the mixed
        # offer succeeded with a classical group.
        if not delivered_pq_kex:
            verdict = "classical-only"
        else:
            verdict = "inconclusive"
    elif result.get("mixed_error") or result.get("pq_only_error"):
        verdict = "inconclusive"
    elif pq_supported and not delivered_pq_kex:
        verdict = "silent-fallback"
        flags.append("silent-fallback")
    elif delivered_pq_kex and auth_pq:
        verdict = "delivered-post-quantum"
    elif delivered_pq_kex:
        verdict = "delivered-hybrid-key-exchange"
    elif not pq_supported:
        verdict = "classical-only"
    else:
        verdict = "inconclusive"

    out["pq_supported"] = pq_supported
    out["delivered_pq_kex"] = delivered_pq_kex
    out["leaf_pq"] = leaf_pq
    out["leaf_slh_dsa"] = leaf_slh_dsa
    out["chain_pq"] = chain_pq
    out["auth_pq"] = auth_pq
    out["kem_level"] = kem_level
    out["auth_level"] = auth_level
    out["level_notes"] = level_notes
    out["p256_ca_keys"] = p256_ca_keys
    out["chrome_2027_blocked"] = chrome_2027_blocked
    out["notes"] = notes
    out["flags"] = flags
    out["verdict"] = verdict
    out["errors"] = errors
    if verdict == "error":
        summary = "error: %s" % (result.get("mixed_error") or "probe failed")
    elif verdict == "silent-fallback":
        summary = ("supports post-quantum key exchange but selected %s "
                   "for the mixed offer" % result.get("mixed_selected_group_name"))
    elif verdict == "delivered-post-quantum":
        summary = "post-quantum key exchange and post-quantum authentication delivered"
    elif verdict == "delivered-hybrid-key-exchange":
        summary = ("post-quantum key exchange delivered (%s), "
                   "authentication is classical"
                   % result.get("mixed_selected_group_name"))
    elif verdict == "classical-only":
        summary = "no post-quantum key exchange support observed"
    else:
        summary = "inconclusive: %s" % ("; ".join(errors) if errors else "partial probe failure")
    out["summary"] = summary
    return out


PQ_SSH_KEX = (
    "mlkem512x25519-sha256", "mlkem512x25519",
    "mlkem768x25519-sha256", "mlkem768x25519",
    "mlkem1024x25519-sha256", "mlkem1024x25519",
    "sntrup761x25519-sha256", "sntrup761x25519",
)


def ssh_verdict(result):
    """Compute the SSH verdict for a probe_ssh() result dict."""
    out = dict(result)
    if result.get("error"):
        out["verdict"] = "error"
        out["summary"] = "error: %s" % result["error"]
        out["kem_level"] = None
        out["level_notes"] = []
        out["notes"] = []
        return out
    offered = result.get("pq_kex_offered") or []
    negotiated = result.get("negotiated_kex")
    kem_level = kem_level_for_kex_name(negotiated)
    level_notes = []
    if kem_level and kem_level != STRONGEST_KEM_LEVEL:
        level_notes.append(_below_strongest_note(kem_level, STRONGEST_KEM_LEVEL))
    out["kem_level"] = kem_level
    out["level_notes"] = level_notes
    out["notes"] = level_notes
    if negotiated in PQ_SSH_KEX:
        out["verdict"] = "delivered-post-quantum"
        out["summary"] = "negotiated post-quantum key exchange (%s)" % negotiated
    elif offered:
        out["verdict"] = "silent-fallback"
        out["summary"] = ("offers post-quantum key exchange (%s) but negotiated %s"
                          % (", ".join(offered), negotiated))
    else:
        out["verdict"] = "classical-only"
        out["summary"] = "no post-quantum key exchange offered; negotiated %s" % negotiated
    return out


def gate_passes(tls_result, requirement):
    """CI gate: does a TLS verdict meet the requirement?

    requirement: "pq-kex" (delivered post-quantum key exchange),
    "full-pq" (delivered post-quantum key exchange and authentication),
    or "no-p256-ca" (the certificate chain contains no P-256 CA key,
    so Chrome will still trust it after March 15, 2027).
    Returns (passed, reason). A probe error never passes.
    """
    verdict = tls_result.get("verdict")
    if verdict in ("error", "inconclusive"):
        return False, "probe %s: %s" % (verdict, tls_result.get("summary", ""))
    if requirement == "pq-kex":
        if tls_result.get("delivered_pq_kex"):
            return True, "delivered post-quantum key exchange"
        return False, tls_result.get("summary", "requirement not met")
    if requirement == "full-pq":
        if tls_result.get("delivered_pq_kex") and tls_result.get("auth_pq"):
            return True, "delivered post-quantum key exchange and authentication"
        return False, tls_result.get("summary", "requirement not met")
    if requirement == "no-p256-ca":
        if tls_result.get("chrome_2027_blocked"):
            affected = ", ".join(
                "certificate %d (%s)" % (entry["index"], entry["subject"] or "no subject")
                for entry in tls_result.get("p256_ca_keys") or [])
            return False, ("certificate chain contains a P-256 CA key: %s"
                           % affected)
        return True, "no P-256 CA key in the certificate chain"
    raise ValueError("unknown requirement %r" % requirement)
