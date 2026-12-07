"""Compatibility entry point: ``python main.py`` keeps working from a clone.

The CLI lives in ``cloudtriage.cli``; once installed, use the ``cspm`` command.
"""

from cloudtriage.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
