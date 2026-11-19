"""Module entrypoint enabling `python -m soc_copilot`."""

from __future__ import annotations

import sys

from soc_copilot.main import main

if __name__ == "__main__":
    sys.exit(main())
