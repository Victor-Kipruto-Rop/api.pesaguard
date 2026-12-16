"""Compatibility adapter for the canonical scheduled reporting module."""

import sys

from pesaguard.modules.reporting import scheduled_reports as _implementation

if __name__ == "__main__":
    raise SystemExit(_implementation.main())

sys.modules[__name__] = _implementation
