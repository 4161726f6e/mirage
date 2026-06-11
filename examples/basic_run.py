#!/usr/bin/env python3
"""
basic_run.py — minimal Mirage example.

Generates a 30-minute enterprise simulation with 50 users and the generic
attack chain (no named threat actor).  Writes PCAP + all detection outputs.

Usage:
    python examples/basic_run.py
    python examples/basic_run.py --output myfile.pcapng
"""
import argparse
from mirage.generator import main

if __name__ == "__main__":
    import sys
    # Default to a sensible quick example if no args
    if len(sys.argv) == 1:
        sys.argv += [
            "--mode", "both",
            "--users", "50",
            "--duration", "1800",
            "--seed", "42",
            "--output", "basic_example.pcapng",
        ]
    main()
