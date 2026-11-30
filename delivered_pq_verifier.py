#!/usr/bin/env python3
"""Delivered Post-Quantum Verifier — command-line entry point.

Run with no installation: python3 delivered_pq_verifier.py tls example.com
Standard library only. See README.md.
"""

import sys

from dpqv.cli import main

if __name__ == "__main__":
    sys.exit(main())
