"""Command-line interface for the Delivered Post-Quantum Verifier.

Usage:
    python3 delivered_pq_verifier.py tls example.com
    python3 delivered_pq_verifier.py tls example.com --json
    python3 delivered_pq_verifier.py tls example.com --gate --require pq-kex
    python3 delivered_pq_verifier.py ssh example.com
    python3 delivered_pq_verifier.py scan hosts.txt --json-out results.json

Exit codes (gate mode, and scan mode):
    0  requirement met (or, in scan mode, every host met it)
    1  requirement not met by at least one host
    2  probe error / usage error
Without --gate, a single-host probe exits 0 unless the probe itself
failed, in which case it exits 2.
"""

import argparse
import csv
import json
import sys
import time

from . import __version__
from .ssh import probe_ssh
from .tls import probe_tls
from .verdict import gate_passes, ssh_verdict, tls_verdict


def _print_tls_human(result):
    print("Host: %s:%s" % (result["host"], result["port"]))
    print("Verdict: %s" % result["verdict"])
    print("Summary: %s" % result["summary"])
    print("Mixed offer selected group: %s" % result.get("mixed_selected_group_name"))
    print("Post-quantum-only offer selected group: %s"
          % result.get("pq_only_selected_group_name"))
    print("Post-quantum supported: %s" % result.get("pq_supported"))
    print("Delivered post-quantum key exchange: %s" % result.get("delivered_pq_kex"))
    if result.get("kem_level"):
        print("Key exchange level: %s" % result["kem_level"])
    print("Post-quantum authentication: %s" % result.get("auth_pq"))
    if result.get("auth_level"):
        print("Authentication level: %s" % result["auth_level"])
    for note in result.get("notes") or []:
        print("Note: %s" % note)
    if result.get("certificate_verify_scheme_name"):
        print("CertificateVerify scheme: %s"
              % result["certificate_verify_scheme_name"])
    for i, cert in enumerate(result.get("certificates") or []):
        if "error" in cert:
            print("Certificate %d: parse error: %s" % (i, cert["error"]))
            continue
        print("Certificate %d: subject=%s" % (i, cert.get("subject", "")))
        print("  signature algorithm: %s (post-quantum: %s)"
              % (cert.get("signature_algorithm"),
                 cert.get("signature_algorithm_is_pq")))
        print("  public key algorithm: %s (post-quantum: %s)"
              % (cert.get("public_key_algorithm"),
                 cert.get("public_key_algorithm_is_pq")))
        if cert.get("public_key_curve"):
            print("  public key curve: %s" % cert["public_key_curve"])
        if "is_ca" in cert:
            print("  CA certificate: %s" % cert["is_ca"])
    if result.get("p256_ca_keys"):
        print("P-256 CA keys: %s" % ", ".join(
            "certificate %d (%s)" % (entry["index"], entry["subject"] or "no subject")
            for entry in result["p256_ca_keys"]))
    print("Chrome March 2027 blocked: %s" % result.get("chrome_2027_blocked"))
    if result.get("flags"):
        print("Flags: %s" % ", ".join(result["flags"]))
    if result.get("errors"):
        print("Probe notes: %s" % "; ".join(result["errors"]))
    if not result.get("finished_verified"):
        print("Note: server Finished message was not verified "
              "(certificate data is still what the server presented).")


def _print_ssh_human(result):
    print("Host: %s:%s" % (result["host"], result["port"]))
    print("Verdict: %s" % result["verdict"])
    print("Summary: %s" % result["summary"])
    if result.get("banner"):
        print("Banner: %s" % result["banner"])
    print("Post-quantum KEX offered: %s"
          % (", ".join(result.get("pq_kex_offered") or []) or "none"))
    print("Negotiated KEX: %s" % result.get("negotiated_kex"))
    if result.get("kem_level"):
        print("Key exchange level: %s" % result["kem_level"])
    for note in result.get("notes") or []:
        print("Note: %s" % note)
    print("Host key algorithms offered: %s"
          % (", ".join(result.get("server_host_key_algorithms") or [])))
    if result.get("pq_host_key_offered"):
        print("Post-quantum host key algorithms offered: %s"
              % ", ".join(result["pq_host_key_offered"]))


def _parse_host_line(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if ":" in line and not line.startswith("["):
        host, _, port = line.rpartition(":")
        try:
            return host, int(port)
        except ValueError:
            return line, None
    return line, None


def cmd_tls(args):
    result = tls_verdict(probe_tls(args.host, port=args.port, timeout=args.timeout))
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        _print_tls_human(result)
    if args.gate:
        passed, reason = gate_passes(result, args.require)
        print("Gate (%s): %s, %s" % (args.require, "PASS" if passed else "FAIL", reason))
        return 0 if passed else (2 if result["verdict"] in ("error", "inconclusive") else 1)
    return 0 if result["verdict"] not in ("error",) else 2


def cmd_ssh(args):
    result = ssh_verdict(probe_ssh(args.host, port=args.port, timeout=args.timeout))
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        _print_ssh_human(result)
    return 0 if result["verdict"] != "error" else 2


def cmd_scan(args):
    hosts = []
    with open(args.hosts_file, encoding="utf-8") as fh:
        for line in fh:
            parsed = _parse_host_line(line)
            if parsed:
                hosts.append(parsed)
    results = []
    worst = 0
    for host, port in hosts:
        if args.protocol in ("tls", "both"):
            port_tls = port or 443
            result = tls_verdict(probe_tls(host, port=port_tls, timeout=args.timeout))
            result["protocol"] = "tls"
            results.append(result)
            if not args.json_out:
                print("%s:%s tls %s: %s" % (host, port_tls, result["verdict"], result["summary"]))
            if args.gate:
                passed, _ = gate_passes(result, args.require)
                if not passed:
                    worst = 2 if result["verdict"] in ("error", "inconclusive") else max(worst, 1)
            elif result["verdict"] == "error":
                worst = max(worst, 2)
        if args.protocol in ("ssh", "both"):
            port_ssh = port or 22
            result = ssh_verdict(probe_ssh(host, port=port_ssh, timeout=args.timeout))
            result["protocol"] = "ssh"
            results.append(result)
            if not args.json_out:
                print("%s:%s ssh %s: %s" % (host, port_ssh, result["verdict"], result["summary"]))
            if result["verdict"] == "error":
                worst = max(worst, 2)
        time.sleep(args.delay)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, default=str)
        print("Wrote %d results to %s" % (len(results), args.json_out))
    if args.csv_out:
        with open(args.csv_out, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["host", "port", "protocol", "verdict", "summary",
                             "pq_supported", "delivered_pq_kex", "auth_pq",
                             "mixed_selected_group", "pq_only_selected_group",
                             "kem_level", "auth_level",
                             "chrome_2027_blocked", "p256_ca_keys"])
            for r in results:
                writer.writerow([
                    r.get("host"), r.get("port"), r.get("protocol"),
                    r.get("verdict"), r.get("summary"),
                    r.get("pq_supported"), r.get("delivered_pq_kex"),
                    r.get("auth_pq"),
                    r.get("mixed_selected_group_name"),
                    r.get("pq_only_selected_group_name"),
                    r.get("kem_level"), r.get("auth_level"),
                    r.get("chrome_2027_blocked"),
                    "; ".join("%d:%s" % (entry["index"], entry["subject"])
                              for entry in r.get("p256_ca_keys") or []),
                ])
        print("Wrote %d results to %s" % (len(results), args.csv_out))
    return worst


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="delivered_pq_verifier",
        description="Verify that post-quantum protection was actually "
                    "delivered on the wire, not just configured.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_tls = sub.add_parser("tls", help="probe one host over TLS")
    p_tls.add_argument("host")
    p_tls.add_argument("--port", type=int, default=443)
    p_tls.add_argument("--timeout", type=float, default=10.0)
    p_tls.add_argument("--json", action="store_true")
    p_tls.add_argument("--gate", action="store_true",
                       help="exit non-zero unless the requirement is met")
    p_tls.add_argument("--require", choices=["pq-kex", "full-pq", "no-p256-ca"],
                       default="pq-kex")
    p_tls.set_defaults(func=cmd_tls)

    p_ssh = sub.add_parser("ssh", help="probe one host over SSH")
    p_ssh.add_argument("host")
    p_ssh.add_argument("--port", type=int, default=22)
    p_ssh.add_argument("--timeout", type=float, default=10.0)
    p_ssh.add_argument("--json", action="store_true")
    p_ssh.set_defaults(func=cmd_ssh)

    p_scan = sub.add_parser("scan", help="probe a list of hosts, one per line")
    p_scan.add_argument("hosts_file")
    p_scan.add_argument("--protocol", choices=["tls", "ssh", "both"], default="tls")
    p_scan.add_argument("--timeout", type=float, default=10.0)
    p_scan.add_argument("--delay", type=float, default=0.25,
                        help="seconds between probes (default 0.25)")
    p_scan.add_argument("--json-out")
    p_scan.add_argument("--csv-out")
    p_scan.add_argument("--gate", action="store_true")
    p_scan.add_argument("--require", choices=["pq-kex", "full-pq", "no-p256-ca"],
                        default="pq-kex")
    p_scan.set_defaults(func=cmd_scan)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
