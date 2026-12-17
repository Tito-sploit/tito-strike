#!/usr/bin/env python3
"""Tito Strike - authorised web application vulnerability scanner.

Authorized use only. See README.md before running it against anything.
"""

import sys

from titostrike.cli import main

if __name__ == "__main__":
    sys.exit(main())
