#!/usr/bin/env python3
"""Standalone CVS1 order-tolerant import entry point.

Usage::

    python3 tools/cvs_import.py INPUT --output OUT.cvs [--max-FIELD N] [--metrics]

``INPUT`` is a regular CVS1 v1 record file or ``-`` for non-seekable stdin.
The input follows the CVS1 byte contract and limits; the only relaxation is
that distinct keys inside each map may arrive in any order.  The published
``OUT.cvs`` is a byte-canonical CVS1 frame consumable by the existing
``verify`` and ``decode`` commands.

This is a thin wrapper over ``python3 -B -m canonical_value_stream import``
so the archive station has one independent script entry point.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from canonical_value_stream.__main__ import main  # noqa: E402

if __name__ == '__main__':
    sys.argv = [sys.argv[0], 'import', *sys.argv[1:]]
    sys.exit(main())
