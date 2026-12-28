"""``python -m sentineld``: the same as the ``sentineld`` command."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
