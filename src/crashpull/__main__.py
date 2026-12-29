"""Module entrypoint for `python -m crashpull`."""

from __future__ import annotations

import sys

from crashpull.cli import main

if __name__ == "__main__":
    sys.exit(main())
