"""
CLI entry point — thin wrapper so both of these work identically:

    mirage --mode both --users 100 ...
    python -m mirage --mode both --users 100 ...

When installed via pip, the console_scripts entry point calls cli.main().
When run directly from source, __main__.py handles sys.path setup first.
"""
import sys
import os

# Ensure the package root is on sys.path when invoked as a script
_this_dir   = os.path.dirname(os.path.abspath(__file__))
_pkg_parent = os.path.dirname(_this_dir)
if _pkg_parent not in sys.path:
    sys.path.insert(0, _pkg_parent)

from mirage.generator import main

if __name__ == "__main__":
    main()
