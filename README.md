# Delivered Post-Quantum Verifier

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24678351.svg)](https://doi.org/10.5281/zenodo.24678351)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)

Paper: https://doi.org/10.5281/zenodo.24678351

A server can advertise ML-KEM-768, have it in its config, and still
serve a classical session: it can prefer X25519 when both are offered,
negotiate a hybrid key exchange but authenticate with ECDSA, or present
an ML-DSA leaf on a classical chain. Nothing breaks when that happens.
No error is logged, no test fails, and the usual scanners do not notice,
because they read configuration and code, not the handshake. This tool
reads the handshake.

## What it does

For one host, over TLS 1.3, it runs three probes:

1. **Mixed offer.** A ClientHello offering X25519MLKEM768 first, then
   X25519, P-256 and P-384. The group the server selects is the key
   exchange that would be delivered to a modern client.
2. **Post-quantum-only offer.** A ClientHello offering only
   X25519MLKEM768. If the server selects it here but a classical group
   in the mixed offer, it supports post-quantum key exchange but does
   not deliver it. That is the silent-fallback case.
3. **Certificate probe.** A separate classical handshake, completed
   with a pure-Python TLS 1.3 client, that reads the certificate chain
   and the CertificateVerify signature scheme. This judges
   authentication separately from key exchange.

For SSH it sends a KEXINIT offering `mlkem768x25519-sha256` first and
reads the server's KEXINIT, then computes the key exchange that would
actually be negotiated from the two lists. It also reports the
ML-KEM parameter level of the negotiated exchange and any
post-quantum host key algorithms the server offers, including the
hybrid `ssh-mldsa44-ed25519` family.

Verdicts: `delivered-post-quantum`, `delivered-hybrid-key-exchange`,
`silent-fallback`, `classical-only`, `inconclusive`, `error`.

Flags: `hybrid-kex-with-classical-auth`,
`post-quantum-leaf-on-classical-chain`, `slh-dsa-leaf-on-classical-chain`,
`post-quantum-authentication`, `p256-ca-key`.

The report also names the negotiated parameter level, ML-KEM-512/768/1024
and ML-DSA-44/65/87, and says so when the level is below the strongest.
`slh-dsa-leaf-on-classical-chain`.

Parameter levels: the report names the level that was negotiated,
not only the algorithm. Key exchange reports ML-KEM-512, ML-KEM-768,
or ML-KEM-1024 from the selected group, and authentication reports
ML-DSA-44, ML-DSA-65, or ML-DSA-87 from the certificate chain. The
same levels appear in `--json` output as `kem_level` and
`auth_level`, and in CSV output. When the negotiated level is below
the strongest (ML-KEM-1024, ML-DSA-87), the output says so, because
guidance recommends the highest security level the application can
support.

The certificate parser also recognises SLH-DSA leaves. SLH-DSA is
hash-based, not lattice-based, so it is the unstructured backup if
structured lattices weaken. A leaf that uses it on an otherwise
classical chain is flagged separately from an ML-DSA leaf.

Chrome March 2027 check: from March 15, 2027, Chrome will stop
trusting any certificate chain containing a CA key on the P-256
curve (secp256r1). The parser records whether each certificate is a
CA certificate and the named curve of its public key, and flags a
chain that contains a P-256 CA key as `p256-ca-key`, naming the
affected certificates. The rule covers CA keys only: a P-256 leaf
key on an otherwise clean chain is not flagged. The JSON output
carries `p256_ca_keys` (chain positions and subjects) and
`chrome_2027_blocked`, and CSV output adds the same two columns.
The gate `--require no-p256-ca` fails when a P-256 CA key is
present and passes otherwise.

## Install

No installation. Python 3.8 or later, standard library only.

```
python3 delivered_pq_verifier.py tls example.com
```

There is no OpenSSL 3.5 dependency and no liboqs dependency. The
TLS 1.3 client in this tool is pure Python (X25519, HKDF-SHA256,
AES-128-GCM). It is a probe, not a production TLS implementation, and
must not be used as one.

## Usage

```
python3 delivered_pq_verifier.py tls example.com
python3 delivered_pq_verifier.py tls example.com --json
python3 delivered_pq_verifier.py tls example.com --gate --require pq-kex
python3 delivered_pq_verifier.py tls example.com --gate --require full-pq
python3 delivered_pq_verifier.py tls example.com --gate --require no-p256-ca
python3 delivered_pq_verifier.py ssh example.com
python3 delivered_pq_verifier.py scan hosts.txt --json-out results.json --csv-out results.csv
python3 delivered_pq_verifier.py scan hosts.txt --protocol both --gate
```

Exit codes: 0 means the requirement was met (or, without `--gate`,
the probe ran); 1 means the requirement was not met; 2 means a probe
error or a usage error.

Scan mode reads one host per line (`host` or `host:port`, `#` for
comments), waits 0.25 seconds between probes by default, and writes
machine-readable results. Only handshake probes are sent: no logins,
no application requests, no heavy traffic.

## How the post-quantum offer works

The key share offered for X25519MLKEM768 is a genuinely generated
ML-KEM-768 public key (1184 bytes, embedded in `dpqv/constants.py`,
generated with the `cryptography` library 50.0.2; the matching private
key was never saved) followed by a fresh X25519 public key (32 bytes).
The order is group-specific: for X25519MLKEM768 the ML-KEM key comes
first, per RFC 10024 section 4.1.

Two things that look like shortcuts do not work, and both were found
by testing against a real post-quantum server (Go 1.27.4):

- Random bytes as the ML-KEM public key: the server answers with an
  `illegal_parameter` alert. Servers validate the public key.
- ML-KEM key second, X25519 first: same alert. The order is part of
  the format.

The verifier reads the ServerHello and stops. It never completes a
post-quantum handshake, so it never needs the matching private key,
and it never decapsulates anything.

## What it does not do

- It does not validate certificate chains or decide whether a chain
  is trusted. It reports what the server presented.
- It does not complete a post-quantum handshake. Key exchange is
  judged from the ServerHello group selection; authentication is judged
  from a separate classical handshake. A server could in principle
  present different certificates depending on the negotiated group;
  the tool reports the certificate from the classical handshake and
  says so.
- It does not probe IKEv2/IPsec or QUIC. TLS and SSH only.
- It does not scan at internet scale. It is a per-host verifier and a
  small-sample measurement tool. For a large sample, respect
  rate limits.

## Testing

```
python3 -m unittest discover -s tests -v
```

48 tests, all passing (Python 3.12.3, OpenSSL 3.0.13,
OpenSSH 9.6p1. Go 1.27.4 is used only to
build the test server fixture in `tests/fixtures/`).

The suite covers: X25519 against RFC 7748 vectors, AES and AES-GCM
against FIPS 197 and NIST vectors, DER parsing against real
certificates plus synthetic ML-DSA and SLH-DSA certificates, SSH
KEXINIT parsing against a fake server, parameter-level reporting for
TLS and SSH, verdict rules for every verdict, a local
classical-only OpenSSL server (verdict `classical-only`, Finished
verified), a local Go 1.27.4 post-quantum server with an ML-DSA-65
certificate (verdict `delivered-post-quantum`) and with an ECDSA
certificate (verdict `delivered-hybrid-key-exchange`), and a local
preference-order server that demonstrates silent fallback on the wire
(mixed offer gets x25519, post-quantum-only offer gets
X25519MLKEM768, verdict `silent-fallback`, Finished verified).

The Go fixture is in `tests/fixtures/pq_test_server.go`; build it
with Go 1.27 or later. The preference-order server is
`tests/fixtures/preference_server.py`, standard-library Python plus
the system `openssl` command for one RSA-PSS signature per handshake.
It exists because neither Go 1.27.4 nor OpenSSL 3.5.4 can be
configured to prefer a classical group: both follow the client's
group order. The tool itself does not need OpenSSL 3.5.4.

## Measurement

`measurement/` holds the lab measurement and the protocol for a
public measurement. The lab measurement ran the verifier against
six controlled servers: classical-only (OpenSSL 3.0), delivered
post-quantum (Go 1.27.4, ML-DSA-65 certificate), delivered hybrid key
exchange (Go 1.27.4 and OpenSSL 3.5.4, classical certificates),
silent fallback (the preference-order server), and a Go server whose
prefer-classical configuration had no effect. See
`measurement/README.md` for the numbers and the method.

## Background

NIST standardised ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA
(FIPS 205) in August 2024. NIST IR 8547 (October 2026) deprecates
RSA and elliptic-curve cryptography after 2030 and disallows them
after 2035. Browsers and OpenSSH 10 default to hybrid post-quantum
key exchange. What lags is proof: the adoption studies published in
November 2026 measure what servers advertise or support, not what a
given client actually receives. This tool measures the second thing.

Related work: Chopra and Rathi, "PQC Validator: Validating
Post-Quantum Readiness in Cloud-Native 5G Core Networks",
arXiv:2605.01454 (2 May 2026); Han, "Nothing Breaks: No Single Peer
Can Soundly Gate Post-Quantum Delivery", arXiv:2609.07849
(7 September 2026); Haque et al., "Empirical Assessment of
Post-Quantum Cryptography Adoption Status in TLS", arXiv:2611.09707
(6 November 2026); Haque et al., "Empirical Study of Post-Quantum
Cryptography Adoption Status in SSH Infrastructure", arXiv:2611.09703
(6 November 2026).

The accompanying paper is in `paper/`.

## Related tool: Jargon

This tool checks what live servers actually negotiate. To check what
your own codebase contains, use
[Jargon](https://github.com/ozayyyy/Jargon), a read-only inventory
scanner that finds every cryptographic algorithm in a directory of
code, configs, certificates and keys, RSA, ECDSA, Ed25519, ML-KEM,
ML-DSA, SLH-DSA and hybrids, and reports what is classical, hybrid,
post-quantum or deprecated, so a team can plan its migration.

## Citation

If you use this tool, please cite it:

```bibtex
@misc{Asghar_Delivered_Post-Quantum_Verifier_2026,
  author = {Asghar, Muhammad Osama},
  title = {Delivered Post-Quantum Verifier},
  year = {2026},
  doi = {10.5281/zenodo.24678351},
  url = {https://github.com/ozayyyy/pq-verifier}
}
```
