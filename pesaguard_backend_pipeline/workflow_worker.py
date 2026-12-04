"""Compatibility entrypoint for the canonical scheduled workflow worker."""

from __future__ import annotations

import sys

from pesaguard.workers.scheduled import workflow_worker as _implementation

sys.modules[__name__] = _implementation

if __name__ == "__main__":
    raise SystemExit(_implementation.main())
