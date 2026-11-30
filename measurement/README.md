# Measurement

## Lab measurement (run 30 November 2026)

The verifier was run against six controlled local servers with
its own scan mode. Raw results are in `results.json` and
`results.csv`; the targets are listed in `lab-hosts.txt`.

| Target | Server | Verdict |
| --- | --- | --- |
| 127.0.0.1:18445 | OpenSSL 3.0 `s_server`, self-signed RSA certificate | classical-only |
| 127.0.0.1:18446 | Go 1.27.4, X25519MLKEM768 preferred, self-signed ML-DSA-65 certificate | delivered-post-quantum |
| 127.0.0.1:18447 | Go 1.27.4, X25519MLKEM768 preferred, self-signed ECDSA P-256 certificate | delivered-hybrid-key-exchange |
| 127.0.0.1:18448 | Go 1.27.4, X25519 listed first in CurvePreferences, ECDSA certificate | delivered-hybrid-key-exchange |
| 127.0.0.1:18449 | Minimal preference-order server, X25519 preferred, self-signed RSA certificate | silent-fallback |
| 127.0.0.1:18450 | OpenSSL 3.5.4 `s_server`, X25519MLKEM768 preferred, self-signed RSA certificate | delivered-hybrid-key-exchange |

All six verdicts were demonstrated on the wire. The silent-fallback
server is the minimal preference-order server in
`tests/fixtures/preference_server.py`: it prefers X25519 over
X25519MLKEM768, so the mixed offer selects x25519 while the
post-quantum-only offer selects X25519MLKEM768, and it completes the
classical handshake (Finished verified, RSA certificate parsed). It
exists because neither production stack in the lab can be configured
to prefer a classical group. Go's TLS server treats CurvePreferences
as a set of supported groups and selects by the client's offered
order, so listing X25519 first on the server had no effect — the
server still selected X25519MLKEM768 (target 18448). OpenSSL 3.5.4
behaves the same way: `s_server -groups X25519:X25519MLKEM768`
still negotiates X25519MLKEM768 for a client that offers it first,
verified with the stock `s_client`. That is a finding in itself:
with the two stacks tested, a server operator cannot express a
preference for classical key exchange, so a silent fallback by
server preference cannot come from these stacks. It would need a
stack that follows server preference order, or an intermediary that
changes the offer. The tool itself does not need OpenSSL 3.5.4.

No SSH lab measurement is included. The SSH probe is covered by a
fake-server test in `tests/test_der_ssh.py`.

## Public measurement (not yet run)

A public measurement has not been run yet, so no public numbers
are published here.

## Ethics

The probes send a ClientHello and, for the certificate probe, complete
a TLS handshake and close without sending any application data. That
is the same traffic a browser sends when loading a page, minus the
page load. The scan rate (one host per 0.25 seconds, one connection
per probe) is far below ordinary browsing load.
