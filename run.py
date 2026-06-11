#!/usr/bin/env python3
"""
Mirage — standalone entry point.

Run from anywhere:
    python3 run.py --mode both --users 100 --threat-actor APT29 --output exercise.pcapng

This script is equivalent to:
    python3 -m mirage [args]

It exists so Mirage works without a pip install — just unzip and run.
"""
import sys
import os

# Insert the directory containing this script onto sys.path so
# `import mirage` resolves to the sibling mirage/ package regardless
# of the user's working directory.
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.insert(0, _here)

from mirage.generator import main
main()
