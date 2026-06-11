"""
Enables: python -m mirage [args]

Adds the package root to sys.path so this works regardless of where
the user runs it from, as long as they're anywhere inside the extracted
mirage/ directory tree.
"""
import sys
import os

# Walk up from this file (__main__.py is inside mirage/mirage/)
# to find the directory that *contains* the mirage/ package folder,
# then insert it at the front of sys.path so `import mirage` resolves.
_this_dir   = os.path.dirname(os.path.abspath(__file__))  # …/mirage/mirage/
_pkg_parent = os.path.dirname(_this_dir)                   # …/mirage/

if _pkg_parent not in sys.path:
    sys.path.insert(0, _pkg_parent)

from mirage.generator import main
main()
