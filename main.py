"""Compatibility entry point: ``python main.py`` keeps working from a clone.

The CLI lives in ``cspm_ligero.cli``; once installed, use the ``cspm`` command.
"""

from cspm_ligero.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
